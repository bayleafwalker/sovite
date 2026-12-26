"""Fixed per-attempt inference bridge outside the candidate VM.

Existing Sovite model publication and live authorization own the destination.
This bridge adds neither model routing nor a credential registry. Unknown
accounting stops the attempt and retains its durable budget reservation.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager, contextmanager
from decimal import Decimal, InvalidOperation
import hmac
import json
import math
import secrets
import socket
import time
from urllib.parse import urlsplit
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
import uvicorn

from .adapters import RuntimeFailure, model_verify, token_headers
from .connector.helper import validate_body
from .connector.protocol import BODY_LIMIT
from .db import digest
from .model_gateway_client import ModelGatewayInference
from .policy import GO_ENDPOINT,go_endpoint_matches
from .provider_effects import ProviderCall, micro_units
from .repository_native_runtime import check_tools, check_response_tools, need
from .repository_sessions import _unique_pairs


class DirectResponses(ModelGatewayInference):
    """Existing direct owner-published API model, not a fabricated weight helper."""
    def __init__(self, context):
        model = context.model
        endpoint = model.get('endpoint','')
        parsed = urlsplit(endpoint)
        go=model.get('adapter')=='opencode-go'
        need(model.get('adapter') in {'openai-compatible','opencode-go'} and model.get('wire_api') == 'responses'
             and model.get('connection',{}).get('kind') != 'model-gateway'
             and parsed.scheme == 'https' and parsed.hostname and not parsed.username
             and not parsed.password and not parsed.query and not parsed.fragment,
             'native_model_adapter_unavailable')
        if go:
            need(model.get('identity_protocol')=='provider-service' and not model.get('digest')
                 and not model.get('identity_endpoint') and go_endpoint_matches(model),
                 'native_model_adapter_unavailable')
            endpoint=GO_ENDPOINT
        timeout = model.get('timeout_seconds',120)
        need(type(timeout) is int and 1 <= timeout <= 600,'native_model_adapter_unavailable')
        self.direct_model = model
        super().__init__(origin=endpoint.rstrip('/'), token='',verify=model_verify(model),
            binding_id=model['id'],model_id=model['model'],generation=context.generation,
            job_id=context.job_id,fence=context.fence,deadline=context.deadline,
            capability='',workload='',binding_timeout=timeout)
        token_headers(model)  # Existing explicit credential contract, protected side only.

    def _responses_destination(self, request_deadline):
        headers = {**token_headers(self.direct_model),'Content-Type':'application/json','Accept':'text/event-stream',
                   'User-Agent':'sovite-platform/native-responses'}
        if self.direct_model['adapter']=='opencode-go':
            headers.update({'x-opencode-session':self.job_id,'User-Agent':'sovite-platform/opencode-go'})
        return self.origin+'/responses',headers

    def _responses_adapter(self,model):
        return model==self.direct_model and model.get('adapter') in {'openai-compatible','opencode-go'}

    def _responses_exact_numbers(self):
        return self.direct_model['adapter']=='opencode-go'


def transport_for(context):
    model = context.model
    if model.get('connection',{}).get('kind') == 'model-gateway':
        return ModelGatewayInference.from_environment(model=model,generation=context.generation,
            job_id=context.job_id,fence=context.fence,deadline=context.deadline,execution=context.execution)
    return DirectResponses(context)


class Accounting:
    """Owner-reviewed fee/limit facts, which qualification must bind exactly.

    No subscription or unknown-price fallback exists. The reservation ceiling
    must include the actual model/provider maximum billable input-token bound
    (not a token estimate from JSON bytes) and current quota/price evidence before a real
    deployment can be qualified; supplying these numbers is not that evidence.
    """
    def __init__(self, value, model_id, *, adapter=None):
        fields={'model_id','valid_until','maximum_request_bytes','maximum_input_tokens',
            'maximum_output_tokens','reservation_usd','input_usd_per_million','output_usd_per_million'}
        need(type(value) is dict and set(value) in (fields,fields|{'opencode_go'}),
            'native_model_accounting_unavailable')
        self.go=value.get('opencode_go')
        need((self.go is not None)==(adapter=='opencode-go'),'native_model_accounting_unavailable')
        need(value['model_id'] == model_id and type(value['valid_until']) in {int,float}
             and math.isfinite(value['valid_until']) and value['valid_until'] > time.time(),
             'native_model_accounting_unavailable')
        need(type(value['maximum_request_bytes']) is int and 1 <= value['maximum_request_bytes'] <= BODY_LIMIT
             and type(value['maximum_input_tokens']) is int and 1 <= value['maximum_input_tokens'] <= 16*1024*1024
             and type(value['maximum_output_tokens']) is int and 1 <= value['maximum_output_tokens'] <= 32768,
             'native_model_accounting_unavailable')
        self.value = value
        try:
            self.reservation = Decimal(str(value['reservation_usd']))
            self.input_rate = Decimal(str(value['input_usd_per_million']))
            self.output_rate = Decimal(str(value['output_usd_per_million']))
            need(all(number.is_finite() and number > 0 for number in
                     (self.reservation,self.input_rate,self.output_rate)), 'native_model_accounting_unavailable')
            ceiling = (self.input_rate*value['maximum_input_tokens'] +
                       self.output_rate*value['maximum_output_tokens'])/Decimal(1000000)
            need(self.reservation >= ceiling,'native_model_accounting_unavailable')
            if self.go is not None:
                need(type(self.go)is dict and set(self.go)=={'billing_source','reservation_allowance',
                    'maximum_root_allowance','maximum_allowance_per_list_usd'}
                    and self.go['billing_source'] in {'go','go-plus'},'native_model_accounting_unavailable')
                self.allowance_reservation=self.number(self.go['reservation_allowance'],positive=True)
                self.allowance_limit=self.number(self.go['maximum_root_allowance'],positive=True)
                self.allowance_multiplier=self.number(self.go['maximum_allowance_per_list_usd'],positive=True)
                need(self.allowance_reservation>=ceiling*self.allowance_multiplier
                     and self.allowance_limit>=self.allowance_reservation,'native_model_accounting_unavailable')
        except (InvalidOperation,ValueError):
            raise RuntimeFailure('native_model_accounting_unavailable') from None

    @staticmethod
    def number(value,*,positive=False):
        need(type(value)in {int,float,Decimal},'native_model_accounting_unavailable')
        exact=Decimal(str(value))
        need(exact.is_finite() and (exact>0 if positive else exact>=0) and exact<=100000
             and (exact==0 or exact.as_tuple().exponent>=-18 and len(exact.as_tuple().digits)<=24),
             'native_model_accounting_unavailable')
        return exact

    def reserve(self,budget,call_id):
        if self.go is None:
            budget.reserve_cost(call_id,float(self.reservation))
        else:
            budget.reserve_cost(call_id,float(self.reservation),quota={'unit':'opencode-go-allowance',
                'reserved':float(self.allowance_reservation),'limit':float(self.allowance_limit),'actual':None})

    def payload(self, source):
        need(time.time() < self.value['valid_until'],'native_model_accounting_unavailable')
        raw = json.dumps(source,allow_nan=False,separators=(',',':')).encode('utf-8')
        need(len(raw) <= self.value['maximum_request_bytes'],'native_model_accounting_unavailable')
        result = dict(source)
        limit = result.setdefault('max_output_tokens',self.value['maximum_output_tokens'])
        need(type(limit) is int and 1 <= limit <= self.value['maximum_output_tokens'],
             'native_model_accounting_unavailable')
        return result

    def cost(self, usage):
        need(usage is not None and usage['input_tokens'] <= self.value['maximum_input_tokens']
             and usage['output_tokens'] <= self.value['maximum_output_tokens'],'external_execution_uncertain')
        if self.go is not None:return float(self.go_observation(usage)['charge_usd'])
        result = float(self._amount(usage))
        need(math.isfinite(result) and result >= 0,'external_execution_uncertain')
        return result

    def _amount(self, usage):
        return (Decimal(usage['input_tokens'])*self.input_rate +
                Decimal(usage['output_tokens'])*self.output_rate)/Decimal(1000000)

    def canonical_call(self, context, call_id, payload):
        """Bind one request and its reviewed limits for the canonical owner."""
        go = self.go is not None
        return ProviderCall(call_id=call_id,job_id=context.job_id,attempt_id=context.attempt_id,
            model_id=self.value['model_id'],request_digest=digest({'model':self.value['model_id'],'request':payload}),
            maximum_input_tokens=self.value['maximum_input_tokens'],maximum_output_tokens=payload['max_output_tokens'],
            usd_micro=micro_units(self.reservation),
            allowance_micro=micro_units(self.allowance_reservation) if go else 0,
            run_allowance_limit_micro=int(self.allowance_limit*1000000) if go else None)

    def canonical_outcome(self, usage):
        """Return the exact observed amounts, rounded up to micro-units."""
        self.cost(usage)  # Refuses missing usage and usage above the reviewed limits.
        if self.go is None:
            return {'usd_micro':micro_units(self._amount(usage)),'allowance_micro':0,
                    'observation':{'input_tokens':usage['input_tokens'],'output_tokens':usage['output_tokens']}}
        observed = self.go_observation(usage)
        return {'usd_micro':micro_units(Decimal(observed['charge_usd'])),
                'allowance_micro':micro_units(Decimal(observed['allowance'])),'observation':observed}

    def go_observation(self,usage):
        need(self.go is not None and type(usage)is dict
             and type(usage.get('input_tokens'))is int and 0<=usage['input_tokens']<=self.value['maximum_input_tokens']
             and type(usage.get('output_tokens'))is int and 0<=usage['output_tokens']<=self.value['maximum_output_tokens'],
             'external_execution_uncertain')
        meta=usage.get('opencode')
        need(type(meta)is dict and meta.get('billing_source')==self.go['billing_source']
             and (meta.get('estimated') is None or meta.get('estimated') is False),'external_execution_uncertain')
        charge=self.number(usage.get('cost'))
        listed=self.number(meta.get('list_cost'))
        allowance=self.number(meta.get('allowance'))
        tokens=meta.get('tokens')
        token_fields={'input','output','reasoning','cache_read','cache_write_5m','cache_write_1h'}
        need(type(tokens)is dict and set(tokens)==token_fields
             and all(type(value)is int and value>=0 for value in tokens.values())
             and sum(tokens[name] for name in ('input','cache_read','cache_write_5m','cache_write_1h'))
                 <=self.value['maximum_input_tokens']
             and tokens['output']<=self.value['maximum_output_tokens']
             and tokens['reasoning']<=tokens['output'],'external_execution_uncertain')
        # The qualified free Go path cannot silently become balance/BYOK or
        # assume a missing fee is zero. Its positive reservation also covers
        # potential unqualified balance fallback, which remains unresolved.
        need(charge==0 and listed<=self.reservation and allowance<=self.allowance_reservation
             and allowance<=listed*self.allowance_multiplier,'external_execution_uncertain')
        return {'billing_source':meta['billing_source'],'charge_usd':str(charge),
            'list_cost_usd':str(listed),'allowance':str(allowance),
            'allowance_unit':'opencode-go-allowance','estimated':False,
            'input_tokens':usage['input_tokens'],'output_tokens':usage['output_tokens'],
            'billable_tokens':dict(tokens)}

    def settle(self,budget,call_id,usage):
        if self.go is None:
            budget.settle_cost(call_id,self.cost(usage))
        else:
            observed=self.go_observation(usage)
            budget.settle_cost(call_id,float(observed['charge_usd']),quota_actual=observed['allowance'],
                               provider_observation=observed)


class NativeInferenceBridge:
    def __init__(self, context, budget, authorization_check, accounting, *, transport=None):
        self.context, self.budget = context, budget
        self.authorization_check = authorization_check
        self.accounting = Accounting(accounting,context.model['id'],adapter=context.model.get('adapter'))
        self.transport = transport or transport_for(context)
        self.token = secrets.token_urlsafe(32)
        self.failure = asyncio.Event()
        self.failed = False
        self.app = FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
        self.serial = asyncio.Lock()
        self.active = set()
        self.app.post('/v1/responses')(self._responses)

    async def _responses(self, request: Request):
        raw_token = request.headers.get('authorization','').encode('utf-8')
        if not hmac.compare_digest(raw_token,('Bearer '+self.token).encode('ascii')):
            return JSONResponse({'error':{'message':'Native inference unavailable'}},status_code=403)
        task = asyncio.current_task()
        self.active.add(task)
        try:
            async with asyncio.timeout(max(.001,self.context.deadline-time.time())):
                return await self._execute(request)
        except asyncio.CancelledError:
            self.failed = True
            self.failure.set()
            raise
        except Exception:
            self.failed = True
            self.failure.set()
            # Do not echo upstream messages, credentials, or candidate content.
            return JSONResponse({'error':{'message':'Native inference unavailable'}},status_code=409)
        finally:
            self.active.discard(task)

    async def _execute(self, request):
        need(not self.failed,'native_inference_unavailable')
        self.authorization_check()
        need(time.time() < self.context.deadline,'execution_timeout')
        body = bytearray()
        async for block in request.stream():
            body.extend(block)
            need(len(body) <= BODY_LIMIT,'model_protocol_error')
        value = json.loads(body,object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _: need(False,'model_protocol_error'))
        need(type(value) is dict and value.get('model') == self.context.model['model'],
             'model_protocol_error')
        check_tools(value)
        payload = self.accounting.payload(value)
        forwarded = {key:item for key,item in payload.items()
                     if key not in {'client_metadata','prompt_cache_key'}}
        validate_body('responses',json.dumps(forwarded,allow_nan=False).encode(),self.context.model['model'])
        call_id = 'native-model-'+uuid.uuid4().hex
        async with self.serial:
            need(not self.failed,'native_inference_unavailable')
            self.authorization_check()
            canonical = (self.accounting.canonical_call(self.context,call_id,payload)
                         if self.budget.governed() else None)
            if canonical is not None:
                # The owner's one record replaces both legacy records below.
                self.budget.provider_owner.prepare(canonical)
            else:
                self.budget.acquire_slot(call_id)
                self.accounting.reserve(self.budget,call_id)
            # From this point every failure retains the reservation/slot;
            # never replay an ambiguous provider operation or settle $0.
            result = await self.transport.responses(self.context.model,payload,self.authorization_check)
            self.authorization_check()
            check_response_tools(result.response,result.events)
            need(time.time() < self.context.deadline,'execution_timeout')
            if canonical is not None:
                need(self.budget.provider_owner.settle(canonical,**self.accounting.canonical_outcome(result.usage))
                     is True,'external_execution_uncertain')
            else:
                self.accounting.settle(self.budget,call_id,result.usage)
                self.budget.release_slot(call_id)
            self.authorization_check()
            return Response(result.sse,media_type='text/event-stream',headers={'Cache-Control':'no-store'})

    @asynccontextmanager
    async def listen(self):
        class NoSignalsServer(uvicorn.Server):
            @contextmanager
            def capture_signals(self):
                yield
        listener = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        listener.bind(('127.0.0.1',0))
        port = listener.getsockname()[1]
        self.origin = f'http://127.0.0.1:{port}'
        server = NoSignalsServer(uvicorn.Config(self.app,host='127.0.0.1',port=port,
            access_log=False,log_level='critical',lifespan='off',timeout_keep_alive=1))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(min(5,max(.001,self.context.deadline-time.time()))):
                while not server.started:
                    need(not task.done(),'native_inference_unavailable')
                    await asyncio.sleep(.01)
            yield self
        finally:
            self.failed = True
            self.failure.set()
            active = list(self.active)
            for operation in active:
                operation.cancel()
            await asyncio.gather(*active,return_exceptions=True)
            server.should_exit = True
            try:
                await asyncio.wait_for(task,3)
            except TimeoutError:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)
            listener.close()
