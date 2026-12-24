"""Recipe drafts validate a single definition without mutating owner state."""
import copy

from fastapi.testclient import TestClient
from sqlalchemy import func, select
import pytest

from sovite.api import create_app
from sovite.db import AuditEvent, Job
from sovite.operator_recipes import recipe_revision
from sovite.policy import validate_bundle
from test_operator_recipes import CALLER, TOKEN, installed, headers

PATH = "/api/operator-recipes/validate"


def test_recipe_draft_validates_create_and_replace_without_activation(installed):
    platform, bundle, current_recipe = installed
    generation=platform.active()[1]
    draft={**copy.deepcopy(current_recipe),"id":"new-draft","schedule_utc":"09:30","source_revision":"a"*40}
    with platform.db.sessions() as session:
        audit_count=session.scalar(select(func.count()).select_from(AuditEvent))
    with TestClient(create_app(platform.settings,platform)) as client:
        request={"recipe":draft,"expected_generation":generation}
        assert client.post(PATH,headers=headers(CALLER),json=request).status_code==403
        response=client.post(PATH,headers=headers(),json=request)
        assert response.status_code==200
        result=response.json()
        assert result=={"valid":True,"preview_only":True,"action":"create","recipe":draft,
                        "recipe_revision":recipe_revision(draft),"expected_generation":generation,"target_observation":"unknown"}
        candidate={**copy.deepcopy(bundle),"operator_recipes":[current_recipe,result["recipe"]]}
        assert validate_bundle(candidate)["operator_recipes"][-1]==draft
        replacement={**draft,"id":current_recipe["id"]}
        assert client.post(PATH,headers=headers(),json={"recipe":replacement,"expected_generation":generation}).json()["action"]=="replace"
        assert client.post(PATH,headers=headers(),json={**request,"expected_generation":"sha256:"+"0"*64}).status_code==409
        assert client.get("/api/operator-recipes",headers=headers()).json()["items"][0]["id"]==current_recipe["id"]
        assert len(client.get("/api/operator-recipes",headers=headers()).json()["items"])==1
        assert client.get("/api/jobs",headers=headers()).json()["items"]==[]
    assert platform.active()[1]==generation
    with platform.db.sessions() as session:
        assert session.scalar(select(func.count()).select_from(Job))==0
        assert session.scalar(select(func.count()).select_from(AuditEvent))==audit_count


@pytest.mark.parametrize("changes", [{"input_class":"C3"},{"grant_id":"missing-grant"},
    {"target":{"id":"fixture","enrollment_revision":"invalid"}}, {"task":"  "},
    {"schedule_utc":"24:00"},{"source_revision":"main"},{"endpoint":"https://invalid.example"}])
def test_recipe_draft_refuses_invalid_or_unbound_definition(installed, changes):
    platform,_,recipe=installed
    with TestClient(create_app(platform.settings,platform)) as client:
        response=client.post(PATH,headers=headers(),json={"recipe":{**recipe,**changes},"expected_generation":platform.active()[1]})
        assert response.status_code==422
        assert response.json()["detail"]["code"]=="invalid_recipe"


def test_hosted_recipe_draft_refused(tmp_path):
    from test_hosting import build_hosted

    settings,platform,_,_=build_hosted(tmp_path)
    try:
        with TestClient(create_app(settings,platform)) as client:
            body={"expected_generation":platform.active()[1],"recipe":{"id":"private-draft"}}
            assert client.post(PATH,headers=headers(settings.operator_token),json=body).status_code==403
    finally:
        platform.db.engine.dispose()
