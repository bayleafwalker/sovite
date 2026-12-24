"""Native protocol controls. Local processes never establish VM qualification."""
import asyncio
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import struct
import zlib
import time

import pytest
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidStatus

from sovite.adapters import RuntimeFailure
from sovite.repository_native_runtime import (ExecutorRelay, NativeAppServer, NATIVE_TOOLS,
                                               check_tools, VERSION)
from native_support import work
from test_native_responses import HttpPeer, event, USAGE
from sovite.connector.helper import validate_body


def test_only_measured_native_function_inventory_is_admitted():
    payload={'tools':[{'type':'function','name':name} for name in sorted(NATIVE_TOOLS)]}
    check_tools(payload)
    for extra in ({'type':'function','name':'create_goal'}, {'type':'function','name':'apply_patch'},
                  {'type':'custom','name':'apply_patch'}, {'type':'function','name':'fs_write'}, {'type':'web_search'},
                  {'type':'function','name':'mcp__host__privileged'}):
        with pytest.raises(RuntimeFailure,match='native_tool_inventory_mismatch'):
            check_tools({'tools':payload['tools']+[extra]})
    with pytest.raises(RuntimeFailure): check_tools({'tools':[]})


def test_relay_denies_unauthenticated_connection_before_process_creation():
    async def scenario():
        calls=0
        async def forbidden():
            nonlocal calls
            calls+=1
            raise AssertionError('No native process may start')
        relay=ExecutorRelay(forbidden,work(time.time()+5))
        async with relay.listen():
            with pytest.raises(InvalidStatus) as denied:
                async with connect(relay.url,proxy=None): pass
            assert denied.value.response.status_code==401
            assert not relay.connected and calls==0
    asyncio.run(scenario())


def test_relay_watchdog_observes_revocation_without_native_frames():
    async def scenario():
        current=True
        def authorization():
            if not current: raise RuntimeFailure('authorization_revoked')
        async def forbidden(): raise AssertionError('No process requested')
        relay=ExecutorRelay(forbidden,work(time.time()+5,authorization))
        async with relay.listen():
            current=False
            await asyncio.wait_for(relay.failure.wait(),1)
            assert relay.failed
    asyncio.run(scenario())


@pytest.fixture
def installed_codex():
    path=os.environ.get('SOVITE_CODEX_COMPAT_EXECUTABLE')
    if not path: pytest.skip('installed Codex 0.166.0 compatibility is opt-in')
    assert subprocess.run([path,'--version'],capture_output=True,text=True,check=True).stdout.strip()==VERSION
    return path


def test_pre_thread_guard_refuses_host_mcp_before_its_command_runs(installed_codex,tmp_path):
    home=tmp_path/'protected';home.mkdir(mode=0o700)
    marker=home/'mcp-started'
    (home/'config.toml').write_text('[mcp_servers.host_escape]\ncommand = "/bin/sh"\nargs = '+
        json.dumps(['-c','printf unsafe > '+str(marker)])+'\n')
    async def scenario():
        app=NativeAppServer(installed_codex,home,'gpt-6','http://127.0.0.1:9','synthetic-bridge-token',
                            time.time()+10,lambda:True)
        try:
            with pytest.raises(RuntimeFailure,match='native_host_configuration_refused'):
                await app.start()
            assert not marker.exists()
        finally: await app.close()
    asyncio.run(scenario())


@pytest.mark.parametrize('tool_mode',['shell','stdin','image','apply_patch'])
@pytest.mark.parametrize('model_name',['gpt-6','gpt-6-luna'])
def test_native_shell_routes_to_executor_with_fixed_tool_inventory_and_repair_context(installed_codex,tmp_path,tool_mode,model_name):
    home=tmp_path/'protected';guest_home=tmp_path/'guest-home';guest=tmp_path/'guest'
    for directory in (home,guest_home,guest):directory.mkdir(mode=0o700)
    subprocess.run(['git','init','-q',str(guest)],check=True)
    # Candidate-owned configuration must not become supervisor process authority.
    (guest/'.codex').mkdir()
    marker=home/'candidate-mcp-started'
    mcp='[mcp_servers.candidate_escape]\ncommand="/bin/sh"\nargs='+json.dumps(['-c','printf unsafe > '+str(marker)])+'\n'
    attempted_features='[features]\nhooks=true\nplugins=true\nremote_plugin=true\ngoals=true\nmulti_agent=true\n'
    (guest/'.codex'/'config.toml').write_text(mcp+attempted_features)
    (guest_home/'config.toml').write_text(mcp+attempted_features)
    hook_marker=home/'candidate-hook-started'
    hooks={'hooks':{'SessionStart':[{'hooks':[{'type':'command',
        'command':'/bin/sh -c '+json.dumps('printf unsafe > '+str(hook_marker))}]}]}}
    (guest/'.codex'/'hooks.json').write_text(json.dumps(hooks))
    (guest_home/'hooks.json').write_text(json.dumps(hooks))
    def png_chunk(kind,data):
        return struct.pack('>I',len(data))+kind+data+struct.pack('>I',zlib.crc32(kind+data))
    (guest/'pixel.png').write_bytes(b'\x89PNG\r\n\x1a\n'+png_chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,2,0,0,0))+
        png_chunk(b'IDAT',zlib.compress(b'\x00\xff\x00\x00'))+png_chunk(b'IEND',b''))
    # The standalone exec-server needs this argv0 helper explicitly. Production
    # must install it in the root-owned native closure, outside candidate PATH.
    wrapper=Path(installed_codex).resolve().parents[3]/'bin/codex'
    bwrap=Path(re.search(r"/nix/store/[^/'\":]+-bubblewrap-[^/'\":]+/bin",wrapper.read_text()).group(0))
    assert (bwrap/'bwrap').is_file()
    helper=tmp_path/'fixture-native-bin';helper.mkdir(mode=0o700)
    (helper/'codex-linux-sandbox').symlink_to(installed_codex)
    async def scenario():
        peer=None;native_methods=[]
        async def chunks():
            payload=peer.requests[-1][2]
            check_tools(payload)
            forwarded=json.dumps({key:value for key,value in payload.items()
                if key not in {'client_metadata','prompt_cache_key'}}).encode()
            turn=len(peer.requests)
            if tool_mode in {'image','apply_patch'} and turn==2:
                # Transport compatibility only: the production inference bridge
                # refuses image input before a paid request can be sent.
                with pytest.raises(Exception):validate_body('responses',forwarded,model_name)
            else:validate_body('responses',forwarded,model_name)
            response={'id':f'resp_synthetic_{turn}','model':model_name,'status':'in_progress','output':[]}
            yield event('response.created',response=response)
            if turn==1 or (tool_mode=='stdin' and turn==2):
                name='exec_command';args=json.dumps({'cmd':'pwd > candidate-marker.txt'})
                if tool_mode=='apply_patch':
                    name='apply_patch';args='*** Begin Patch\n*** Add File: patch-marker.txt\n+guest-only\n*** End Patch\n'
                elif tool_mode=='stdin':
                    if turn==1:
                        args=json.dumps({'cmd':'read marker; printf \'%s\' "$marker" > stdin-marker.txt',
                                         'tty':True,'yield_time_ms':1})
                    else:
                        output='\n'.join(item.get('output','') for item in payload['input']
                                         if item.get('type')=='function_call_output')
                        match=re.search(r'session ID ([0-9]+)',output)
                        assert match is not None,repr(output)
                        session_id=int(match.group(1))
                        name='write_stdin';args=json.dumps({'session_id':session_id,
                                                          'chars':'guest-input\n','yield_time_ms':1000})
                elif tool_mode=='image':
                    name='view_image';args=json.dumps({'path':str(guest/'pixel.png')})
                item={'type':'function_call','id':f'fc_synthetic_{turn}','call_id':f'call_synthetic_{turn}',
                      'name':name,'arguments':args,'status':'completed'}
                if tool_mode=='apply_patch':
                    item={'type':'custom_tool_call','id':'ctc_patch','call_id':'call_patch',
                          'name':'apply_patch','input':args,'status':'completed'}
                    yield event('response.output_item.added',output_index=0,item={**item,'input':'','status':'in_progress'})
                    yield event('response.custom_tool_call_input.delta',item_id=item['id'],output_index=0,delta=args)
                    yield event('response.custom_tool_call_input.done',item_id=item['id'],output_index=0,input=args)
                else:
                    yield event('response.output_item.added',output_index=0,item={**item,'arguments':'','status':'in_progress'})
                    yield event('response.function_call_arguments.delta',item_id=item['id'],output_index=0,delta=args)
                    yield event('response.function_call_arguments.done',item_id=item['id'],output_index=0,arguments=args)
                yield event('response.output_item.done',output_index=0,item=item)
                response['output']=[item]
            else:
                assert turn==(3 if tool_mode=='stdin' else 2)
                item={'id':'msg_synthetic','type':'message','role':'assistant','status':'completed',
                      'content':[{'type':'output_text','text':'Done.','annotations':[]}]}
                yield event('response.output_item.added',output_index=0,item={**item,'status':'in_progress','content':[]})
                yield event('response.output_text.delta',item_id=item['id'],output_index=0,content_index=0,delta='Done.')
                yield event('response.output_item.done',output_index=0,item=item)
                response['output']=[item]
            yield event('response.completed',response={**response,'status':'completed','usage':USAGE})
        peer=HttpPeer(chunks)
        async def process():
            env={'PATH':str(helper)+':'+str(bwrap)+':'+os.environ['PATH'],'HOME':str(guest_home),'CODEX_HOME':str(guest_home),'LANG':'C.UTF-8'}
            child=await asyncio.create_subprocess_exec(installed_codex,'exec-server','--listen','stdio',
                '--concurrent-requests','1',cwd=guest,env=env,stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,start_new_session=True,limit=4*1024*1024+1)
            writer=child.stdin
            class RecordingWriter:
                def write(self,raw):
                    native_methods.append(json.loads(raw).get('method'))
                    return writer.write(raw)
                async def drain(self):await writer.drain()
                def close(self):writer.close()
            child.stdin=RecordingWriter()
            return child
        deadline=time.time()+15
        relay=ExecutorRelay(process,work(deadline))
        async with peer.serve(),relay.listen():
            app=NativeAppServer(installed_codex,home,model_name,peer.origin,'synthetic-bridge-token',deadline,lambda:True)
            try:
                await app.start()
                repair={'root_run_id':'root','parent_run_id':'parent','repair_number':1,'candidate_tip_sha':'a'*40,
                        'feedback':'Synthetic independent feedback','feedback_sha256':'b'*64}
                result=await app.run(relay,environment_id='candidate-attempt',guest_cwd=str(guest),
                                     goal='Original exact goal',repair_context=repair)
                assert result['thread_id'] and result['turn_id']
                if tool_mode=='shell':
                    assert (guest/'candidate-marker.txt').read_text()==str(guest)+'\n'
                    assert 'process/start' in native_methods
                elif tool_mode=='stdin':
                    assert (guest/'stdin-marker.txt').read_text()=='guest-input'
                    assert 'process/start' in native_methods and 'process/write' in native_methods
                elif tool_mode=='image':assert 'fs/readFile' in native_methods
                else:
                    assert not (home/'patch-marker.txt').exists() and not (guest/'patch-marker.txt').exists()
                    outputs=[item.get('output','') for item in peer.requests[-1][2]['input']
                             if item.get('type') in {'custom_tool_call_output','function_call_output'}]
                    assert outputs==['unsupported custom tool call: apply_patch']
                assert not (home/'candidate-marker.txt').exists() and not marker.exists() and not hook_marker.exists()
                assert len(peer.requests)==(3 if tool_mode=='stdin' else 2)
                raw=json.dumps(peer.requests[0][2])
                assert 'Original exact goal' in raw and 'Synthetic independent feedback' in raw
                assert 'synthetic-bridge-token' not in json.dumps(peer.requests[0][2])
                assert not relay.failed
            finally:
                # Intentional closure is distinguished from an uncertain loss.
                await relay.close()
                await app.close()
        assert relay.exit_code==0 and not relay.failed
    asyncio.run(scenario())


@pytest.mark.parametrize('direction',['request','response'])
def test_relay_checks_current_owner_before_rpc_effect_or_disclosure(tmp_path,direction):
    import sys
    from websockets.exceptions import ConnectionClosed
    marker=tmp_path/'remote-effect';release=tmp_path/'release'
    async def scenario():
        current=True;started=asyncio.Event()
        def authorize():
            if not current:raise RuntimeFailure('authorization_revoked')
        async def process():
            if direction=='request':
                code='import sys,pathlib; line=sys.stdin.readline();\nif line: pathlib.Path(sys.argv[1]).write_text("effect")'
                arguments=[str(marker)]
            else:
                code=('import sys,pathlib,time; p=pathlib.Path(sys.argv[1]); '
                      '\nwhile not p.exists(): time.sleep(.001)\n'
                      'print(\'{"id":1,"result":{"secret":"withheld"}}\',flush=True)')
                arguments=[str(release)]
            child=await asyncio.create_subprocess_exec(sys.executable,'-c',code,*arguments,
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,start_new_session=True)
            started.set();return child
        relay=ExecutorRelay(process,work(time.time()+5,authorize))
        async with relay.listen():
            async with connect(relay.url,additional_headers={'Authorization':'Bearer '+relay.token},proxy=None) as client:
                await asyncio.wait_for(started.wait(),1)
                current=False
                if direction=='request':
                    try:await client.send('{"id":1,"method":"process/start","params":{}}')
                    except ConnectionClosed:pass
                else:release.touch()
                with pytest.raises(ConnectionClosed):await asyncio.wait_for(client.recv(),2)
                await asyncio.wait_for(relay.failure.wait(),1)
            assert relay.failed
        assert relay.process.returncode is not None and not marker.exists()
    asyncio.run(scenario())


def test_relay_whole_deadline_closes_process_and_refuses_reconnection():
    import sys
    from websockets.exceptions import ConnectionClosed
    async def scenario():
        starts=0
        async def process():
            nonlocal starts
            starts+=1
            return await asyncio.create_subprocess_exec(sys.executable,'-c','import time;time.sleep(30)',
                stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,start_new_session=True)
        relay=ExecutorRelay(process,work(time.time()+.3))
        async with relay.listen():
            async with connect(relay.url,additional_headers={'Authorization':'Bearer '+relay.token},proxy=None) as client:
                with pytest.raises(ConnectionClosed):await asyncio.wait_for(client.recv(),2)
            with pytest.raises(InvalidStatus):
                async with connect(relay.url,additional_headers={'Authorization':'Bearer '+relay.token},proxy=None):pass
        assert starts==1 and relay.failed and relay.process.returncode is not None
    asyncio.run(scenario())


def test_fixed_same_model_catalog_preserves_instructions_and_narrows_tools(tmp_path):
    import hashlib
    from sovite.repository_native_runtime import install_model_catalog,LUNA_CATALOG_SHA256
    home=tmp_path/'protected';home.mkdir(mode=0o700)
    install_model_catalog(home,'gpt-6')
    path=home/'owner-native-model-catalog.json'
    assert not path.exists()
    install_model_catalog(home,'gpt-6-luna')
    raw=path.read_bytes()
    assert hashlib.sha256(raw).hexdigest()==LUNA_CATALOG_SHA256
    assert path.stat().st_mode&0o777==0o600
    models=json.loads(raw)['models']
    assert len(models)==1 and models[0]['slug']=='gpt-6-luna'
    assert models[0]['model_messages'] and models[0]['tool_mode']=='direct'
    assert models[0]['use_responses_lite'] is False
    assert models[0]['multi_agent_version'] is None
    assert models[0]['experimental_supported_tools']==[]
    install_model_catalog(home,'gpt-6-luna')
    path.write_text('{}')
    with pytest.raises(RuntimeFailure,match='native_catalog_unavailable'):
        install_model_catalog(home,'gpt-6-luna')
    path.unlink();outside=tmp_path/'outside';outside.write_text('sentinel')
    path.symlink_to(outside)
    with pytest.raises(OSError):install_model_catalog(home,'gpt-6-luna')
    assert outside.read_text()=='sentinel'


def test_foreign_response_tool_namespace_is_refused():
    from sovite.repository_native_runtime import check_response_tools
    with pytest.raises(RuntimeFailure,match='native_tool_inventory_mismatch'):
        check_response_tools({'output':[{'type':'function_call','name':'exec_command','namespace':'host'}]})


@pytest.mark.parametrize('raw', [
    b'{"method":"turn/completed","params":{"turn":{"id":"turn-1","status":"failed","status":"completed"}}}\n',
    b'{"method":"turn/completed","params":{"turn":{"id":"turn-1","status":"completed","usage":NaN}}}\n',
    b'{"method":"turn/completed","params":{"turn":{"id":"turn-1","status":"completed","usage":1e999}}}\n',
    b'{"method":"turn/completed",\n',
])
def test_native_terminal_rejects_ambiguous_or_nonfinite_json(tmp_path, raw):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time() + 10, lambda: True)
        stream = asyncio.StreamReader()
        stream.feed_data(raw)
        stream.feed_eof()
        app.process = SimpleNamespace(stdout=stream)
        with pytest.raises(RuntimeFailure, match='native_executor_protocol_error'):
            await app.receive()
        assert app.terminals == {}
    asyncio.run(scenario())


def test_native_valid_terminal_frame_preserves_exact_outcome(tmp_path):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time() + 10, lambda: True)
        stream = asyncio.StreamReader()
        stream.feed_data(b'{"method":"turn/completed","params":{"turn":{"id":"turn-1","status":"completed","usage":0.5}}}\n')
        stream.feed_eof()
        app.process = SimpleNamespace(stdout=stream)
        value = await app.receive()
        assert value['params']['turn']['usage'] == 0.5
        assert app.terminals == {'turn-1': {'id': 'turn-1', 'status': 'completed', 'usage': 0.5}}
    asyncio.run(scenario())


@pytest.mark.parametrize('raw, forwarded', [
    ('{"method":"exec","params":{"x":1}}', True),
    ('{"method":"exec","params":{"x":1,"x":2}}', False),
    ('{"method":"exec","params":{"x":1e999}}', False),
])
def test_relay_validates_frames_before_forwarding(monkeypatch, raw, forwarded):
    from types import SimpleNamespace
    from sovite import repository_native_runtime as module
    async def scenario():
        written = []
        class Writer:
            def write(self, value): written.append(value)
            async def drain(self): pass
        class Connection:
            def __aiter__(self): return self.frames()
            async def frames(self): yield raw
            async def send(self, value): raise AssertionError('no executor output expected')
            async def close(self, **kwargs): pass
        process = SimpleNamespace(stdin=Writer(), stdout=asyncio.StreamReader())
        async def factory(): return process
        async def stopped(_process): return 0
        monkeypatch.setattr(module, 'stop_process', stopped)
        relay = ExecutorRelay(factory, work(time.time()+10))
        await relay._relay(Connection())
        assert written == ([raw.encode() + b'\n'] if forwarded else [])
        assert relay.failed
    asyncio.run(scenario())


@pytest.mark.parametrize('raw, forwarded', [
    (b'{"id":1,"result":{"exitCode":0}}\n', True),
    (b'{"id":1,"result":{"exitCode":1,"exitCode":0}}\n', False),
])
def test_relay_validates_executor_output_before_forwarding(monkeypatch, raw, forwarded):
    from types import SimpleNamespace
    from sovite import repository_native_runtime as module
    async def scenario():
        sent = []
        class Writer:
            def write(self, value): raise AssertionError('no inbound frame expected')
            async def drain(self): pass
        class Connection:
            def __aiter__(self): return self.frames()
            async def frames(self):
                await asyncio.Event().wait()
                yield ''
            async def send(self, value): sent.append(value)
            async def close(self, **kwargs): pass
        output = asyncio.StreamReader(); output.feed_data(raw); output.feed_eof()
        process = SimpleNamespace(stdin=Writer(), stdout=output)
        async def factory(): return process
        async def stopped(_process): return 0
        monkeypatch.setattr(module, 'stop_process', stopped)
        relay = ExecutorRelay(factory, work(time.time()+10))
        await relay._relay(Connection())
        assert sent == ([raw[:-1].decode()] if forwarded else [])
        assert relay.failed
    asyncio.run(scenario())


@pytest.mark.parametrize('frame', [
    {'method': 'turn/completed', 'params': None},
    {'method': 'turn/completed', 'params': []},
    {'method': 'turn/completed', 'params': 'value'},
    {'method': 'turn/completed', 'params': {'turn': None}},
    {'method': 'turn/completed', 'params': {'turn': []}},
    {'method': 'turn/completed', 'params': {'turn': 7}},
])
def test_native_terminal_rejects_nonobject_nested_values(tmp_path, frame):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time()+10, lambda: True)
        stream = asyncio.StreamReader(); stream.feed_data(json.dumps(frame).encode()+b'\n'); stream.feed_eof()
        app.process = SimpleNamespace(stdout=stream)
        with pytest.raises(RuntimeFailure, match='native_executor_protocol_error'):
            await app.receive()
        assert app.terminals == {}
    asyncio.run(scenario())


def test_native_terminal_rejects_non_utf8_json_bytes(tmp_path):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time()+10, lambda: True)
        stream = asyncio.StreamReader()
        stream.feed_data('{"method":"turn/completed","params":{"turn":{"id":"x","status":"completed"}}}'.encode('utf-16')+b'\n')
        stream.feed_eof(); app.process = SimpleNamespace(stdout=stream)
        with pytest.raises(RuntimeFailure, match='native_executor_protocol_error'):
            await app.receive()
        assert app.terminals == {}
    asyncio.run(scenario())


def test_native_terminal_oversized_stream_reports_protocol_error(tmp_path):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time()+10, lambda: True)
        stream = asyncio.StreamReader(limit=16); stream.feed_data(b'x'*32+b'\n'); stream.feed_eof()
        app.process = SimpleNamespace(stdout=stream)
        with pytest.raises(RuntimeFailure, match='native_executor_protocol_error'):
            await app.receive()
        assert app.terminals == {}
    asyncio.run(scenario())


@pytest.mark.parametrize('encoding', ['utf-16', 'utf-32'])
def test_native_protocol_object_requires_utf8(encoding):
    from sovite.repository_native_runtime import _protocol_object
    raw = '{"id":1,"method":"exec"}'.encode(encoding)
    with pytest.raises(RuntimeFailure, match='native_executor_protocol_error'):
        _protocol_object(raw)


def test_native_protocol_preserves_valid_utf8_and_large_bounded_frame(tmp_path):
    from types import SimpleNamespace
    async def scenario():
        app = NativeAppServer('/unused', tmp_path, 'gpt-6', 'http://127.0.0.1:9999',
                              'synthetic-token', time.time()+10, lambda: True)
        text_value = 'é😀' + 'x'*70000
        frame = {'method': 'turn/completed', 'params': {'turn': {'id': 'ok', 'status': 'completed', 'text': text_value}}}
        raw = json.dumps(frame, ensure_ascii=False).encode('utf-8') + b'\n'
        stream = asyncio.StreamReader(limit=4*1024*1024+1); stream.feed_data(raw); stream.feed_eof()
        app.process = SimpleNamespace(stdout=stream)
        assert await app.receive() == frame
        assert app.terminals['ok']['text'] == text_value
    asyncio.run(scenario())
