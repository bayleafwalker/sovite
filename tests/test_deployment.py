"""Render deployment boundaries, including their rejected configurations."""
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

CHART = Path(__file__).resolve().parents[1] / 'deploy/helm/sovite'
pytestmark = pytest.mark.skipif(not shutil.which('helm'), reason='Helm is required')


def render(tmp_path, values):
    path = tmp_path / 'values.yaml'
    path.write_text(yaml.safe_dump(values))
    return subprocess.run(['helm', 'template', 'sovite', str(CHART), '-n', 'sovite', '-f', str(path)],
                          capture_output=True, text=True)


def test_recipe_event_sources_opt_in_only_on_control(tmp_path):
    disabled = render(tmp_path, {})
    assert disabled.returncode == 0, disabled.stderr
    assert 'SOVITE_RECIPE_EVENT_SOURCES_FILE' not in disabled.stdout
    assert 'recipe-events' not in disabled.stdout

    enabled = render(tmp_path, {'control': {'recipeEventSourcesSecret': 'forge-hooks'}})
    assert enabled.returncode == 0, enabled.stderr
    rows = list(yaml.safe_load_all(enabled.stdout))
    pod = next(row for row in rows if row['kind'] == 'Deployment'
               and row['metadata']['name'] == 'sovite-control')['spec']['template']['spec']
    control = next(container for container in pod['containers'] if container['name'] == 'control')
    # Removing just the three opt-in entries must restore the default manifests.
    control['env'].remove({'name': 'SOVITE_RECIPE_EVENT_SOURCES_FILE', 'value': '/recipe-events/sources.json'})
    control['volumeMounts'].remove({'name': 'recipe-events', 'mountPath': '/recipe-events', 'readOnly': True})
    pod['volumes'].remove({'name': 'recipe-events', 'secret': {
        'secretName': 'forge-hooks', 'defaultMode': 0o440,
        'items': [{'key': 'sources.json', 'path': 'sources.json'}]}})
    assert rows == list(yaml.safe_load_all(disabled.stdout))


def test_native_workspace_stays_read_only_and_ambiguous_sources_fail(tmp_path):
    values = {'nativeHarness': {'enabled': True, 'workspace': {'configMap': 'approved-input'}}}
    result = render(tmp_path, values)
    assert result.returncode == 0, result.stderr
    rows = list(yaml.safe_load_all(result.stdout))
    pod = next(r for r in rows if r['kind'] == 'Deployment' and r['metadata']['name'] == 'sovite-native-harness')['spec']['template']['spec']
    assert next(v for v in pod['volumes'] if v['name'] == 'approved-workspace')['configMap']['name'] == 'approved-input'
    assert next(v for v in pod['containers'][0]['volumeMounts'] if v['name'] == 'approved-workspace')['readOnly'] is True
    values['nativeHarness']['workspace']['existingClaim'] = 'second-input'
    assert render(tmp_path, values).returncode != 0
    values['nativeHarness']['workspace'].pop('existingClaim')
    values['nativeHarness']['enabled'] = False
    assert render(tmp_path, values).returncode != 0


def test_cilium_paths_have_exact_roles_and_ports_and_api_needs_binding(tmp_path):
    values = {'networkPolicy': {'ciliumAPIServer': True, 'controlIngress': {'ciliumGateway': True}},
              'kubernetesTools': {'enabled': True, 'apiServerCIDRs': ['192.0.2.10/32']}}
    result = render(tmp_path, values)
    assert result.returncode == 0, result.stderr
    rows = list(yaml.safe_load_all(result.stdout))
    policies = {r['metadata']['name']: r['spec'] for r in rows if r['kind'] == 'CiliumNetworkPolicy'}
    api = policies['sovite-kubernetes-api']
    assert api['endpointSelector']['matchLabels']['sovite.component'] == 'worker'
    assert api['egress'] == [{'toEntities': ['kube-apiserver'], 'toPorts': [{'ports': [{'port': '6443', 'protocol': 'TCP'}]}]}]
    gateway = policies['sovite-gateway-ingress']
    assert gateway['endpointSelector']['matchLabels']['sovite.component'] == 'control'
    assert gateway['ingress'] == [{'fromEntities': ['ingress'], 'toPorts': [{'ports': [{'port': '8080', 'protocol': 'TCP'}]}]}]
    values['kubernetesTools']['apiServerCIDRs'] = []
    assert render(tmp_path, values).returncode != 0


def test_worker_job_timeout_is_explicit_and_configurable(tmp_path):
    def worker_env(values):
        result = render(tmp_path, values)
        assert result.returncode == 0, result.stderr
        rows = list(yaml.safe_load_all(result.stdout))
        pod = next(r for r in rows if r and r['kind'] == 'Deployment' and r['metadata']['name'] == 'sovite-worker')['spec']['template']['spec']
        return {e['name']: e.get('value') for e in pod['containers'][0]['env']}
    assert worker_env({})['SOVITE_JOB_TIMEOUT_SECONDS'] == '300'
    assert worker_env({'worker': {'jobTimeoutSeconds': 900}})['SOVITE_JOB_TIMEOUT_SECONDS'] == '900'


def test_database_lifecycle_settings_reach_control_and_worker(tmp_path):
    for values, schema, migrate in (({}, '', 'startup'), ({'database': {'schema': 'workspace_sovite', 'migrate': 'never'}}, 'workspace_sovite', 'never')):
        result = render(tmp_path, {**values, 'nativeHarness': {'enabled': True}})
        assert result.returncode == 0, result.stderr
        rows = [row for row in yaml.safe_load_all(result.stdout) if row]
        for name in ('sovite-control', 'sovite-worker', 'sovite-native-harness'):
            pod = next(row for row in rows if row['kind'] == 'Deployment' and row['metadata']['name'] == name)['spec']['template']['spec']
            env = {entry['name']: entry.get('value') for entry in pod['containers'][0]['env']}
            if name == 'sovite-native-harness':
                assert not any(key.startswith('SOVITE_DATABASE_') for key in env)
            else:
                assert env['SOVITE_DATABASE_SCHEMA'] == schema
                assert env['SOVITE_DATABASE_MIGRATE'] == migrate
    for database in ({'migrate': 'sometimes'}, {'schema': 'has.dot'}, {'schema': 'UPPER'}, {'schema': 'a' * 64},
                     {'schema': 'public'}, {'schema': 'pg_temp'}, {'schema': 'information_schema'}):
        assert render(tmp_path, {'database': database}).returncode != 0


def test_worker_and_native_harness_do_not_receive_control_auth_tokens(tmp_path):
    result = render(tmp_path, {'nativeHarness': {'enabled': True}})
    assert result.returncode == 0, result.stderr
    rows = [row for row in yaml.safe_load_all(result.stdout) if row]
    deployments = {
        row['metadata']['name']: row['spec']['template']['spec']['containers'][0]
        for row in rows
        if row['kind'] == 'Deployment'
    }
    envs = {
        name: {entry['name'] for entry in container['env']}
        for name, container in deployments.items()
    }

    assert {'SOVITE_OPERATOR_TOKEN', 'SOVITE_CALLER_TOKENS'} <= envs['sovite-control']
    assert not ({'SOVITE_OPERATOR_TOKEN', 'SOVITE_CALLER_TOKENS', 'SOVITE_HARNESS_TOKEN'} & envs['sovite-worker'])
    assert not ({'SOVITE_DATABASE_URL', 'SOVITE_OPERATOR_TOKEN', 'SOVITE_CALLER_TOKENS'} & envs['sovite-native-harness'])
    assert 'SOVITE_HARNESS_TOKEN' in envs['sovite-native-harness']


def test_remote_worker_is_https_scoped_and_has_no_platform_or_storage_credentials(tmp_path):
    values = {
        'remoteWorker': {
            'enabled': True,
            'controlUrl': 'https://sovite.apps.kotona.app',
            'instanceId': 'remote-agent-1',
            'credentials': [{'env': 'AGENT_API_KEY', 'key': 'REMOTE_AGENT_API_KEY'}],
            'persistenceLabels': {
                'recurring-job.longhorn.io/source': 'enabled',
                'recurring-job-group.longhorn.io/backup-tier': 'backup-tier',
            },
        },
        'networkPolicy': {
            'extraDnsNames': ['sovite.apps.kotona.app'],
            'remoteWorkerPeers': [{
                'hosts': ['203.0.113.8'],
                'cidrs': ['203.0.113.8/32'],
                'ports': [443],
            }],
        },
    }
    result = render(tmp_path, values)
    assert result.returncode == 0, result.stderr
    rows = [row for row in yaml.safe_load_all(result.stdout) if row]
    journal_pvc = next(
        row for row in rows
        if row['kind'] == 'PersistentVolumeClaim'
        and row['metadata']['name'] == 'sovite-remote-execution-state'
    )
    assert journal_pvc['metadata']['labels'] == values['remoteWorker']['persistenceLabels']
    deployment = next(row for row in rows if row['kind'] == 'Deployment' and row['metadata']['name'] == 'sovite-remote-worker')
    pod = deployment['spec']['template']['spec']
    container = pod['containers'][0]
    assert pod['securityContext']['fsGroup'] == 10001
    assert pod['securityContext']['fsGroupChangePolicy'] == 'OnRootMismatch'
    env = {entry['name']: entry for entry in container['env']}
    assert container['command'] == ['sovite-remote-worker']
    assert env['SOVITE_CONTROL_URL']['value'] == 'https://sovite.apps.kotona.app'
    assert env['SOVITE_EXECUTION_API_VERSION']['value'] == '1'
    assert env['SOVITE_EXECUTION_INSTANCE_ID']['value'] == 'remote-agent-1'
    assert env['SOVITE_EXECUTION_TOKEN']['valueFrom']['secretKeyRef']['key'] == 'SOVITE_EXECUTION_TOKEN'
    assert env['AGENT_API_KEY']['valueFrom']['secretKeyRef']['key'] == 'REMOTE_AGENT_API_KEY'
    forbidden = {'SOVITE_DATABASE_URL', 'SOVITE_DATABASE_SCHEMA', 'SOVITE_DATABASE_MIGRATE',
                 'SOVITE_S3_ENDPOINT', 'SOVITE_S3_BUCKET', 'AWS_ACCESS_KEY_ID',
                 'AWS_SECRET_ACCESS_KEY', 'SOVITE_OPERATOR_TOKEN', 'SOVITE_CALLER_TOKENS',
                 'SOVITE_EXECUTION_TOKENS'}
    assert forbidden.isdisjoint(env)
    assert {volume['name'] for volume in pod['volumes']} == {'state', 'tmp'}
    assert next(volume for volume in pod['volumes'] if volume['name'] == 'state')['persistentVolumeClaim']['claimName'] == 'sovite-remote-execution-state'
    policies = [row for row in rows if row['kind'] == 'NetworkPolicy']
    owner_egress = next(row for row in policies if row['metadata']['name'] == 'sovite-remote-worker-egress')['spec']
    assert owner_egress['podSelector']['matchLabels']['sovite.component'] == 'remote-worker'
    assert owner_egress['egress'] == [{'to': [{'ipBlock': {'cidr': '203.0.113.8/32'}}],
                                       'ports': [{'protocol': 'TCP', 'port': 443}]}]
    dns = next(row for row in rows if row['kind'] == 'CiliumNetworkPolicy' and row['metadata']['name'] == 'sovite-private-dns')
    assert {'matchName': 'sovite.apps.kotona.app'} in dns['spec']['egress'][0]['toPorts'][0]['rules']['dns']
    assert 'SOVITE_EXECUTION_TOKENS' in {
        entry['name'] for entry in next(row for row in rows if row['kind'] == 'Deployment' and row['metadata']['name'] == 'sovite-control')['spec']['template']['spec']['containers'][0]['env']
    }

    for bad in (
        {'controlUrl': 'http://sovite.apps.kotona.app'},
        {'controlUrl': ''},
        {'instanceId': 'bad/identity'},
        {'apiVersion': 3},
        {'credentials': [{'env': 'SOVITE_DATABASE_URL', 'key': 'bad'}]},
    ):
        candidate = {'remoteWorker': {**values['remoteWorker'], **bad}, 'networkPolicy': values['networkPolicy']}
        assert render(tmp_path, candidate).returncode != 0

    for bad_labels in (
        {'unsafe key': 'enabled'},
        {'backup-tier': 'x' * 64},
        {'x' * 254: 'enabled'},
        {f'label-{index}': 'enabled' for index in range(33)},
    ):
        candidate = {
            'remoteWorker': {**values['remoteWorker'], 'persistenceLabels': bad_labels},
            'networkPolicy': values['networkPolicy'],
        }
        assert render(tmp_path, candidate).returncode != 0


def test_remote_worker_can_only_reach_same_release_native_harness_when_enabled(tmp_path):
    def rendered(values):
        result = render(tmp_path, values)
        assert result.returncode == 0, result.stderr
        return [row for row in yaml.safe_load_all(result.stdout) if row]

    def assert_boundary(rows, enabled):
        policies = [row for row in rows if row['kind'] == 'NetworkPolicy']
        harness_policy = next(row for row in policies if row['metadata']['name'] == 'sovite-native-harness')['spec']
        harness = next(row for row in rows if row['kind'] == 'Deployment' and row['metadata']['name'] == 'sovite-native-harness')
        assert harness_policy['podSelector']['matchLabels'] == {
            'app.kubernetes.io/instance': 'sovite', 'sovite.component': 'native-harness'}
        assert harness['spec']['template']['metadata']['labels']['sovite.component'] == 'native-harness'
        assert harness_policy['ingress'][0]['ports'] == [{'protocol': 'TCP', 'port': 8090}]
        sources = harness_policy['ingress'][0]['from']
        components = {source['podSelector']['matchLabels']['sovite.component'] for source in sources}
        assert components == ({'worker', 'remote-worker'} if enabled else {'worker'})
        assert all(source['podSelector']['matchLabels']['app.kubernetes.io/instance'] == 'sovite'
                   for source in sources)
        assert all('namespaceSelector' not in source for source in sources)

        state_ingress = next(row for row in policies if row['metadata']['name'] == 'sovite-state-ingress')['spec']
        state_components = state_ingress['ingress'][0]['from'][0]['podSelector']['matchExpressions'][0]['values']
        assert 'remote-worker' not in state_components
        if enabled:
            remote_egress = next(row for row in policies if row['metadata']['name'] == 'sovite-remote-worker-egress')['spec']
            assert remote_egress['egress'] == [{'to': [{'ipBlock': {'cidr': '203.0.113.8/32'}},],
                                                'ports': [{'protocol': 'TCP', 'port': 443}]}]

    defaults = rendered({'nativeHarness': {'enabled': True}})
    assert_boundary(defaults, False)
    assert not any(row['metadata']['name'] == 'sovite-remote-worker-egress'
                   for row in defaults if row['kind'] == 'NetworkPolicy')

    enabled = rendered({
        'nativeHarness': {'enabled': True},
        'remoteWorker': {'enabled': True, 'controlUrl': 'https://sovite.apps.kotona.app',
                         'instanceId': 'worker-1', 'credentials': [{'env': 'AGENT_API_KEY', 'key': 'AGENT_API_KEY'}]},
        'networkPolicy': {'extraDnsNames': ['sovite.apps.kotona.app'],
                          'remoteWorkerPeers': [{'hosts': ['203.0.113.8'], 'cidrs': ['203.0.113.8/32'], 'ports': [443]}]},
    })
    assert_boundary(enabled, True)


def test_external_model_hosts_need_exact_cidrs_and_provisioned_credentials(tmp_path):
    peer = {'hosts': ['192.0.2.20'], 'cidrs': ['192.0.2.20/32'], 'ports': [8021]}
    values = {'networkPolicy': {'modelPeers': [peer]}, 'modelCredentials': [{'env': 'MODEL_HOST_TOKEN'}], 'nativeHarness': {'enabled': True}}
    result = render(tmp_path, values)
    assert result.returncode == 0, result.stderr
    rows = [r for r in yaml.safe_load_all(result.stdout) if r]
    policy = next(r for r in rows if r['metadata']['name'] == 'sovite-modelpeers-egress')['spec']
    assert policy['egress'] == [{'to': [{'ipBlock': {'cidr': '192.0.2.20/32'}}], 'ports': [{'protocol': 'TCP', 'port': 8021}]}]
    dns = next(r for r in rows if r['metadata']['name'] == 'sovite-private-dns')
    assert '192.0.2.20' not in yaml.safe_dump(dns)
    for name in ('sovite-worker', 'sovite-native-harness'):
        pod = next(r for r in rows if r['kind'] == 'Deployment' and r['metadata']['name'] == name)['spec']['template']['spec']
        env = {e['name']: e for e in pod['containers'][0]['env']}
        assert env['MODEL_HOST_TOKEN']['valueFrom']['secretKeyRef']['key'] == 'MODEL_HOST_TOKEN'
    for bad in ({'cidrs': ['192.0.2.0/24']}, {'cidrs': ['0.0.0.0/0']}, {'hosts': []},
                {'namespaceSelector': {'matchLabels': {'a': 'b'}}, 'podSelector': {'matchLabels': {'a': 'b'}}}):
        assert render(tmp_path, {'networkPolicy': {'modelPeers': [{**peer, **bad}]}}).returncode != 0
    for env in ('SOVITE_DATABASE_URL', 'AWS_SECRET_ACCESS_KEY', 'lower'):
        assert render(tmp_path, {'modelCredentials': [{'env': env}]}).returncode != 0


def test_contract_binds_external_model_to_its_cidr_and_credential():
    import sys
    sys.path.insert(0, str(CHART.parents[2] / 'scripts'))
    from deployment_contract import load_values, peer_allows, validate_bindings
    from sovite.policy import load_bundle
    assert peer_allows([{'hosts': ['192.0.2.20'], 'cidrs': ['192.0.2.20/32'], 'ports': [8021]}], '192.0.2.20', 8021)
    assert not peer_allows([{'hosts': ['models.example'], 'cidrs': ['192.0.2.20/32'], 'ports': [8021]}], 'models.example', 8021)
    assert not peer_allows([{'hosts': ['192.0.2.21'], 'cidrs': ['192.0.2.20/32'], 'ports': [8021]}], '192.0.2.21', 8021)
    assert not peer_allows([{'hosts': ['192.0.2.20'], 'cidrs': ['192.0.2.0/24'], 'ports': [8021]}], '192.0.2.20', 8021)
    bundle, _ = load_bundle(CHART.parents[2] / 'config/platform.kubernetes.yaml')
    native = next(m for m in bundle['models'] if m['id'] == 'native-reasoner')
    native.update(endpoint='https://192.0.2.20:8021/v1', identity_endpoint='https://192.0.2.20:8021', api_key_env='MODEL_HOST_TOKEN')
    values = load_values(CHART, [CHART.parents[2] / 'deploy/examples/reference-values.yaml'])
    values['kubernetesTools']['apiServerCIDRs'] = ['192.0.2.10/32']
    values['networkPolicy']['modelPeers'] = [{'hosts': ['192.0.2.20'], 'cidrs': ['192.0.2.20/32'], 'ports': [8021]}]
    with pytest.raises(ValueError, match='credential'):
        validate_bindings(bundle, values, 'sovite')
    values['modelCredentials'] = [{'env': 'MODEL_HOST_TOKEN'}]
    assert 'native-reasoner' in validate_bindings(bundle, values, 'sovite')['model_bindings']
    native['tls_trust'] = 'model-host'
    with pytest.raises(ValueError, match='trust anchor'):
        validate_bindings(bundle, values, 'sovite')
    values['modelTrust'] = {'model-host': '-----BEGIN CERTIFICATE-----\n'}
    assert 'native-reasoner' in validate_bindings(bundle, values, 'sovite')['model_bindings']
    native.update(endpoint='http://192.0.2.20:8021/v1', identity_endpoint='http://192.0.2.20:8021')
    with pytest.raises(ValueError, match='HTTPS'):
        validate_bindings(bundle, values, 'sovite')


def test_model_trust_is_mounted_where_models_are_called(tmp_path):
    pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
    result = render(tmp_path, {'modelTrust': {'model-host': pem}, 'nativeHarness': {'enabled': True}})
    assert result.returncode == 0, result.stderr
    rows = [r for r in yaml.safe_load_all(result.stdout) if r]
    trust = next(r for r in rows if r['kind'] == 'ConfigMap' and r['metadata']['name'] == 'sovite-model-trust')
    assert trust['data'] == {'model-host.pem': pem}
    for name in ('sovite-worker', 'sovite-native-harness'):
        pod = next(r for r in rows if r['kind'] == 'Deployment' and r['metadata']['name'] == name)['spec']['template']['spec']
        container = pod['containers'][0]
        assert {'name': 'SOVITE_MODEL_TRUST_DIR', 'value': '/model-trust'} in container['env']
        assert {'name': 'model-trust', 'mountPath': '/model-trust', 'readOnly': True} in container['volumeMounts']
        assert next(v for v in pod['volumes'] if v['name'] == 'model-trust')['configMap']['name'] == 'sovite-model-trust'
    assert 'SOVITE_MODEL_TRUST_DIR' not in render(tmp_path, {}).stdout
    assert render(tmp_path, {'modelTrust': {'Bad_Name': pem}}).returncode != 0
    assert render(tmp_path, {'modelTrust': {'model-host': 'not a certificate'}}).returncode != 0


def test_native_permit_profile_is_opt_in_tls_scoped_and_secret_backed(tmp_path):
    legacy = render(tmp_path, {'nativeHarness': {'enabled': True}})
    assert legacy.returncode == 0, legacy.stderr
    legacy_rows = [r for r in yaml.safe_load_all(legacy.stdout) if r]
    assert not any(r['metadata']['name'].endswith(('-native-permit-verifier', '-native-recipient-tls')) for r in legacy_rows)
    old_service = next(r for r in legacy_rows if r['kind'] == 'Service' and r['metadata']['name'] == 'sovite-native-harness')
    assert old_service['spec']['ports'] == [{'name': 'http', 'port': 8090, 'targetPort': 'http'}]
    old_harness = next(r for r in legacy_rows if r['kind'] == 'Deployment' and r['metadata']['name'] == 'sovite-native-harness')
    assert old_harness['spec']['template']['spec']['dnsConfig'] == {"options": [{"name": "ndots", "value": "1"}]}

    result = render(tmp_path, {'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True}})
    assert result.returncode == 0, result.stderr
    rows = [r for r in yaml.safe_load_all(result.stdout) if r]
    resources = {(r['kind'], r['metadata']['name']): r for r in rows}
    harness = resources[('Deployment', 'sovite-native-harness')]['spec']['template']['spec']
    worker = resources[('Deployment', 'sovite-worker')]['spec']['template']['spec']
    control = resources[('Deployment', 'sovite-control')]['spec']['template']['spec']
    assert harness["dnsConfig"] == {"options": [{"name": "ndots", "value": "1"}]}
    hcontainer = harness['containers'][0]
    henv = {e['name']: e for e in hcontainer['env']}
    assert henv["SOVITE_NATIVE_QUALIFICATION_ONLY"]["value"] == "1"
    assert henv['SOVITE_NATIVE_PERMIT_SOCKET']['value'] == '/recipient-permit/permit.sock'
    assert not {'SOVITE_NATIVE_PERMIT_ORIGIN', 'SOVITE_NATIVE_PERMIT_TOKEN', 'SOVITE_NATIVE_PERMIT_CA'} & henv.keys()
    assert henv['SOVITE_HARNESS_TOKEN']['valueFrom']['secretKeyRef']['name'] == 'sovite-native-harness-token'
    assert harness['shareProcessNamespace'] is False and harness['hostPID'] is False and harness['hostNetwork'] is False
    assert hcontainer['args'] == ['sovite.harness_api:create_app', '--factory', '--host', '127.0.0.1', '--port', '8090']
    assert {'name': 'recipient-permit', 'mountPath': '/recipient-permit', 'readOnly': True} in hcontainer['volumeMounts']
    assert not {'harness-tls', 'owner-trust', 'recipient-tls-nginx'} & {m['name'] for m in hcontainer['volumeMounts']}
    tls = next(c for c in harness['containers'] if c['name'] == 'native-recipient-tls')
    permit = next(c for c in harness['containers'] if c['name'] == 'native-recipient-permit')
    assert tls['ports'] == [{'name': 'https', 'containerPort': 8443}]
    assert {m['name'] for m in tls['volumeMounts']} == {'harness-tls', 'recipient-tls-nginx', 'recipient-nginx-tmp'}
    assert not tls.get('env')
    assert not permit.get('ports')
    assert permit['command'] == ['python', '-m', 'sovite.native_permit_relay']
    assert {m['name'] for m in permit['volumeMounts']} == {'owner-trust', 'recipient-permit'}
    assert {'name': 'recipient-permit', 'mountPath': '/recipient-permit'} in permit['volumeMounts']
    penv = {e['name']: e for e in permit['env']}
    assert set(penv) == {'SOVITE_NATIVE_PERMIT_SOCKET', 'SOVITE_NATIVE_PERMIT_ORIGIN', 'SOVITE_NATIVE_PERMIT_TOKEN', 'SOVITE_NATIVE_PERMIT_CA'}
    assert penv['SOVITE_NATIVE_PERMIT_ORIGIN']['value'] == 'https://sovite-control.sovite.svc.cluster.local:8443'
    assert penv['SOVITE_NATIVE_PERMIT_TOKEN']['valueFrom']['secretKeyRef']['name'] == 'sovite-native-permit-token'
    assert penv['SOVITE_NATIVE_PERMIT_CA']['value'] == '/owner-trust/ca.crt'
    for sidecar in (tls, permit):
        assert sidecar['securityContext'] == {'readOnlyRootFilesystem': True, 'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}, 'seccompProfile': {'type': 'RuntimeDefault'}}
    tls_config = resources[('ConfigMap', 'sovite-native-recipient-tls')]['data']['nginx.conf']
    for route in ('/run-fenced', '/cancel', '/health/live', '/health/ready'):
        assert f'location = {route}' in tls_config
        assert f'proxy_pass http://127.0.0.1:8090{route}' in tls_config
    assert 'location / { return 404; }' in tls_config
    assert 'access_log off;' in tls_config
    assert 'proxy_next_upstream off;' in tls_config
    wenv = {e['name']: e for e in worker['containers'][0]['env']}
    assert wenv['SOVITE_HARNESS_TOKEN']['valueFrom']['secretKeyRef'] == henv['SOVITE_HARNESS_TOKEN']['valueFrom']['secretKeyRef']
    assert all(not name.startswith('SOVITE_NATIVE_PERMIT') for name in wenv)
    worker_secret_names = {v['secret']['secretName'] for v in worker['volumes'] if 'secret' in v}
    assert worker_secret_names == {'sovite-native-harness-ca'}
    assert 'SOVITE_NATIVE_PERMIT_TOKEN' in {e['name'] for e in control['containers'][0]['env']}
    verifier = next(c for c in control['containers'] if c['name'] == 'native-permit-verifier')
    assert verifier['ports'] == [{'name': 'permit-https', 'containerPort': 8443}]
    assert verifier['command'] == ['nginx']
    assert verifier['resources'] == {'requests': {'cpu': '10m', 'memory': '16Mi'}, 'limits': {'cpu': '200m', 'memory': '64Mi'}}
    assert verifier['securityContext']['readOnlyRootFilesystem'] is True
    assert control['securityContext']['runAsUser'] == 10001
    config = resources[('ConfigMap', 'sovite-native-permit-verifier')]['data']['nginx.conf']
    assert 'pid /tmp/nginx.pid' in config and 'client_body_temp_path /tmp/client_body' in config
    assert 'if ($request_uri != "/internal/native/v1/check") { return 404; }' in config
    assert 'location = /internal/native/v1/check' in config
    assert 'location / { return 404; }' in config
    assert 'proxy_pass http://127.0.0.1:8080/internal/native/v1/check' in config
    policies = {r['metadata']['name']: r['spec'] for r in rows if r['kind'] == 'NetworkPolicy'}
    assert policies['sovite-native-harness']['ingress'][0]['ports'] == [{'protocol': 'TCP', 'port': 8443}]
    assert policies['sovite-native-harness']['egress'][-1]['ports'] == [{'protocol': 'TCP', 'port': 8443}]
    assert policies['sovite-control-ingress']['ingress'][0]['ports'] == [{'protocol': 'TCP', 'port': 8443}]

    import itertools
    keys = ('harnessTokenSecret', 'permitTokenSecret', 'harnessTlsSecret', 'harnessTrustSecret', 'ownerTlsSecret', 'ownerTrustSecret')
    for first, second in itertools.combinations(keys, 2):
        assert render(tmp_path, {'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True, first: 'shared-secret', second: 'shared-secret'}}).returncode != 0
    for key in keys:
        assert render(tmp_path, {'runtimeSecret': 'shared-secret', 'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True, key: 'shared-secret'}}).returncode != 0

    for bad in (
        {'nativePermit': {'enabled': True}},
        {"nativeHarness": {"enabled": True, "workspace": {"configMap": "input"}}, "nativePermit": {"enabled": True}},
        {'remoteWorker': {'enabled': True}, 'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True}},
        {'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True, 'harnessTokenSecret': 'bad_name'}},
        {'nativeHarness': {'enabled': True}, 'nativePermit': {'enabled': True, 'harnessTokenSecret': 'shared', 'permitTokenSecret': 'shared'}},
    ):
        assert render(tmp_path, bad).returncode != 0


def test_deployment_contract_requires_pinned_https_fenced_native_binding():
    import sys
    sys.path.insert(0, str(CHART.parents[2] / 'scripts'))
    from deployment_contract import load_values, validate_bindings
    from sovite.policy import load_bundle

    bundle, _ = load_bundle(CHART.parents[2] / 'config/platform.kubernetes.yaml')
    native = next(h for h in bundle['harnesses'] if h['kind'] == 'agent-http')
    native.update(endpoint='https://sovite-native-harness.sovite.svc.cluster.local:8443/run-fenced',
                  cancel_endpoint='https://sovite-native-harness.sovite.svc.cluster.local:8443/cancel',
                  tls_trust='recipient-harness')
    values = load_values(CHART, [])
    values['nativeHarness']['enabled'] = True
    values['nativePermit']['enabled'] = True
    values['kubernetesTools'].update(enabled=True, namespace='sovite', apiServerCIDRs=['192.0.2.10/32'])
    with pytest.raises(ValueError, match="requires C0 input and output"):
        validate_bindings(bundle, values, "sovite")
    active = next(grant for grant in bundle["grants"] if grant["agent"] == "code-review")
    active.update(input_class="C0", output_class="C0")
    validate_bindings(bundle, values, 'sovite')
    native['endpoint'] = 'https://sovite-native-harness:8443/run-fenced'
    with pytest.raises(ValueError, match='exact enrolled cluster DNS'):
        validate_bindings(bundle, values, 'sovite')
    native['endpoint'] = 'http://sovite-native-harness.sovite.svc.cluster.local:8443/run-fenced'
    with pytest.raises(ValueError, match='HTTPS'):
        validate_bindings(bundle, values, 'sovite')
    native['endpoint'] = 'https://sovite-native-harness.sovite.svc.cluster.local:8443/run-fenced'
    native['cancel_endpoint'] = 'https://other-host:8443/cancel'
    values['networkPolicy']['harnessPeers'] = [{'hosts': ['other-host'], 'ports': [8443], 'namespaceSelector': {'matchLabels': {'role': 'peer'}}, 'podSelector': {'matchLabels': {'app': 'peer'}}}]
    with pytest.raises(ValueError, match='same enrolled HTTPS origin'):
        validate_bindings(bundle, values, 'sovite')
    native['cancel_endpoint'] = 'https://sovite-native-harness.sovite.svc.cluster.local:8443/cancel'
    values['remoteWorker']['enabled'] = True
    with pytest.raises(ValueError, match='remoteWorker recipe'):
        validate_bindings(bundle, values, 'sovite')


def test_native_sandbox_needs_user_namespace_with_localhost_profile(tmp_path):
    def pod(values):
        result = render(tmp_path, values)
        assert result.returncode == 0, result.stderr
        rows = [r for r in yaml.safe_load_all(result.stdout) if r]
        return next(r for r in rows if r['kind'] == 'Deployment' and r['metadata']['name'] == 'sovite-native-harness')['spec']['template']['spec']
    default = pod({'nativeHarness': {'enabled': True}})
    assert 'hostUsers' not in default and default['securityContext']['seccompProfile'] == {'type': 'RuntimeDefault'}
    env = {e['name']: e.get('value') for e in default['containers'][0]['env']}
    assert env['SOVITE_NATIVE_HOME_ROOT'] == '/native-home'
    assert {'name': 'native-home', 'mountPath': '/native-home'} in default['containers'][0]['volumeMounts']
    sandbox = {'userNamespace': True, 'seccompLocalhostProfile': 'profiles/sovite-codex-sandbox.json'}
    enabled = pod({'nativeHarness': {'enabled': True, 'sandbox': sandbox}})
    assert enabled['hostUsers'] is False
    assert enabled['securityContext']['seccompProfile'] == {'type': 'Localhost', 'localhostProfile': 'profiles/sovite-codex-sandbox.json'}
    assert render(tmp_path, {'nativeHarness': {'enabled': True, 'sandbox': {'seccompLocalhostProfile': 'profiles/x.json'}}}).returncode != 0


def test_shipped_seccomp_profile_only_widens_namespace_syscalls():
    import json
    profile = json.loads((CHART.parents[2] / 'deploy/seccomp/sovite-codex-sandbox.json').read_text())
    assert profile['defaultAction'] == 'SCMP_ACT_ERRNO'
    assert not any('includes' in r or 'excludes' in r for r in profile['syscalls'])
    widened = profile['syscalls'][-1]
    assert widened == {'names': ['unshare', 'clone', 'setns', 'mount', 'umount2', 'pivot_root'], 'action': 'SCMP_ACT_ALLOW'}
    allowed = {n for r in profile['syscalls'][:-1] if r['action'] == 'SCMP_ACT_ALLOW' and not r.get('args') for n in r['names']}
    assert not allowed & {'unshare', 'setns', 'mount', 'umount2', 'pivot_root', 'bpf', 'init_module', 'kexec_load'}
