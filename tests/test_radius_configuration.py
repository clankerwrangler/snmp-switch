import copy,json
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from switchlab.api import create_app
from switchlab.engine import Engine
from switchlab.models import initial_configuration
from switchlab.radius import AccessResult
from test_api import sign_in,change
from test_radius_engine import configured,begin,PEER


def test_radius_server_order_sparse_secret_and_redaction(store):
    cfg=initial_configuration(2);cfg.paused=True
    with TestClient(create_app(store,cfg)) as client:
        sign_in(client,store)
        one=change(client,'/radius/servers',{'label':'Primary','address':'192.0.2.1','secret':'synthetic-one'}).json()['id']
        two=change(client,'/radius/servers',{'label':'Backup','address':'192.0.2.2','secret':'synthetic-two'}).json()['id']
        response=change(client,'/radius/servers',{'id':two,'label':'First','position':0,'secret':''})
        assert response.status_code==200
        saved=client.app.state.topology.get_engine().state.cfg;assert [s.id for s in saved.radius.servers]==[two,one]
        assert saved.radius.servers[0].secret=='synthetic-two'
        state=client.get('/api/v1/state').json();text=json.dumps(state)
        assert 'synthetic-one' not in text and 'synthetic-two' not in text
        assert all(s['has_secret'] and 'secret' not in s for s in state['radius']['servers'])
        before=client.app.state.topology.get_engine().state.cfg.model_dump(mode='json')
        bad=change(client,'/radius/settings',{'nas_identifier':''},method='PATCH')
        assert bad.status_code==422 and client.app.state.topology.get_engine().state.cfg.model_dump(mode='json')==before
        assert change(client,'/radius/settings',{'nas_identifier':'Override'},method='PATCH').status_code==200
        assert change(client,'/radius/settings',{'nas_identifier':None},method='PATCH').status_code==200
        assert client.app.state.topology.get_engine().state.cfg.radius.nas_identifier is None
        assert not store.scoped('sw-1').load().radius.servers
        assert change(client,'/switch/save').status_code==200
        assert [s.id for s in store.scoped('sw-1').load().radius.servers]==[two,one]


def test_templates_make_independent_copies_and_material_references_are_protected(configured,store):
    supplied,pid,eid=configured;cfg=initial_configuration(2);cfg.paused=True
    materials=list(supplied.radius.materials.values());trust=next(m for m in materials if m.kind=='ca');key=next(m for m in materials if m.kind=='client')
    with TestClient(create_app(store,cfg)) as client:
        sign_in(client,store)
        for material in materials:
            assert change(client,'/radius/materials',material.model_dump()).status_code==200
        profile={'method':'peap','identity':'outer','username':'inner-'+'x'*64,'password':'synthetic-profile-password','trust_id':trust.id,'server_name':'radius-probe.invalid'}
        template=change(client,'/radius/templates',{'label':'Profile','profile':profile});assert template.status_code==200
        tid=template.json()['id']
        endpoint=change(client,'/endpoints',{'name':'Client','sources':[{'mac':'02:00:00:00:00:21'}]}).json()['id']
        source_id=client.get('/api/v1/state').json()['endpoints'][endpoint]['sources'][0]['id']
        assert change(client,f'/endpoints/{endpoint}/supplicant',{'source_id':source_id,'template_id':tid}).status_code==200
        assert change(client,f'/endpoints/{endpoint}/supplicant',{'source_id':source_id,'profile':{'username':'custom'}}).status_code==200
        assert change(client,'/radius/templates',{'id':tid,'profile':{'password':'replacement'}}).status_code==200
        saved_catalog=store.get('lab_catalog')
        assert saved_catalog['endpoints'][endpoint]['sources'][0]['supplicant']['password']=='synthetic-profile-password'
        assert saved_catalog['endpoints'][endpoint]['sources'][0]['supplicant']['username']=='custom'
        assert saved_catalog['templates'][tid]['profile']['password']=='replacement' and saved_catalog['templates'][tid]['revision']==1
        assert change(client,f'/radius/materials/{trust.id}',method='DELETE').status_code==422
        before=client.app.state.topology.get_engine().state.cfg.model_dump(mode='json')
        assert change(client,f'/endpoints/{endpoint}/supplicant',{'source_id':source_id,'profile':{'trust_id':'missing'}}).status_code==422
        assert client.app.state.topology.get_engine().state.cfg.model_dump(mode='json')==before
        state=client.get('/api/v1/state').json();text=json.dumps(state)
        assert 'synthetic-profile-password' not in text and 'replacement' not in text and 'BEGIN CERTIFICATE' not in text and 'PRIVATE KEY' not in text
        assert state['endpoints'][endpoint]['sources'][0]['supplicant']['has_password']
        clone=change(client,f'/endpoints/{endpoint}/clone',{}).json()['id']
        saved_catalog=store.get('lab_catalog');assert saved_catalog['endpoints'][clone]['sources'][0]['mac']!=saved_catalog['endpoints'][endpoint]['sources'][0]['mac']
        assert saved_catalog['endpoints'][clone]['sources'][0]['supplicant']==saved_catalog['endpoints'][endpoint]['sources'][0]['supplicant']
        scenario=client.get('/api/v1/scenarios/export').json()
        assert 'radius' not in scenario and all('supplicant' not in s for e in scenario['endpoints'].values() for s in e['sources'])


@pytest.mark.asyncio
async def test_profile_save_preserves_grant_and_jobs_but_restart_does_not(configured):
    cfg,pid,eid=configured;engine=Engine(cfg);capture=await begin(engine,pid,eid)
    await engine.execute('radius-result',{**capture,'result':AccessResult(2,(),PEER,bytes(16))})
    await engine.execute('advance',{'duration_ms':1000})
    session=engine.state.radius_sessions[(pid,capture['mac'])].id
    jobs=copy.deepcopy(engine.state.jobs);fdb=copy.deepcopy(engine.state.fdb);source_id=engine.state.cfg.endpoints[eid].sources[0].id
    await engine.execute('source-supplicant-save',{'id':eid,'source_id':source_id,'profile':{'identity':'future'}})
    assert engine.state.radius_sessions[(pid,capture['mac'])].id==session and engine.state.jobs==jobs and engine.state.fdb==fdb
    await engine.execute('source-supplicant-save',{'id':eid,'source_id':source_id,'profile':{'identity':'restart'},'restart':True})
    assert not engine.state.radius_sessions and not engine.state.fdb and engine.state.up(pid)
    assert engine.state.radius_attempts[(pid,capture['mac'])].id!=capture['attempt_id']
    assert engine.state.jobs==jobs


@pytest.mark.asyncio
async def test_changed_pending_profile_rejects_late_result_and_noop_port_save_preserves_work(configured):
    cfg,pid,eid=configured;engine=Engine(cfg);capture=await begin(engine,pid,eid)
    jobs=copy.deepcopy(engine.state.jobs);gens=copy.deepcopy(engine.state.pgens)
    fields=engine.state.cfg.ports[pid].model_dump();fields={k:v for k,v in fields.items() if k not in ('id','if_index','bridge_port')}
    await engine.execute('port-edit',{'id':pid,'patch':fields})
    assert engine.state.jobs==jobs and engine.state.pgens==gens
    assert engine.state.current_attempt((pid,capture['mac']),capture['attempt_id'])
    source_id=engine.state.cfg.endpoints[eid].sources[0].id
    await engine.execute('source-supplicant-save',{'id':eid,'source_id':source_id,'profile':{'identity':'changed'}})
    before=engine.state
    assert not (await engine.execute('radius-result',{**capture,'result':AccessResult(2,(),PEER,bytes(16))}))['accepted']
    assert engine.state is before and not engine.state.radius_sessions


@pytest.mark.asyncio
async def test_populated_encrypted_v3_store_migration_preserves_baseline_and_reloads(tmp_path):
    from cryptography.fernet import Fernet
    from switchlab.storage import Store
    cfg=initial_configuration(2);cfg.paused=True
    engine=Engine(cfg);ports=list(cfg.ports)
    await engine.execute('vlan-create',{'vid':20,'name':'Preserved VLAN','fdb_id':3020})
    await engine.execute('port-edit',{'id':ports[1],'patch':{'mode':'shared','shared_partner':True,'pvid':20,'admitted':[1,20],'untagged':[20],'alias':'Preserved port'}})
    one=(await engine.execute('endpoint-create',{'name':'Preserved one','metadata':{'fixture':'baseline'},'sources':[{'mac':'02:00:00:00:00:11'},{'mac':'02:00:00:00:00:12','tag':20}]}))['id']
    two=(await engine.execute('endpoint-create',{'name':'Preserved two','sources':[{'mac':'02:00:00:00:00:21','tag':20}]}))['id']
    await engine.execute('attach',{'id':one,'port_id':ports[0]});await engine.execute('attach',{'id':two,'port_id':ports[1]})
    community=(await engine.execute('credential-save',{'label':'Preserved community','community':'synthetic-v3-baseline-community','polling':{'enabled':True,'view_id':'all','networks':['127.0.0.0/8']},'writing':{'enabled':True,'view_id':'interfaces','networks':['192.0.2.0/24']}}))['id']
    group=(await engine.execute('group-save',{'label':'Preserved group','minimum_security_level':'authPriv','polling':{'enabled':True,'view_id':'all'},'writing':{'enabled':False,'view_id':'interfaces'}}))['id']
    await engine.execute('credential-save',{'label':'Preserved user','version':'3','username':'baseline-user','security_level':'authPriv','auth_key':'synthetic-auth-key','priv_key':'synthetic-priv-key','group_id':group})
    await engine.execute('target-save',{'address':'192.0.2.8','port':2162,'credential_id':community,'enabled':False})
    legacy=engine.state.cfg.model_dump(mode='json');legacy['schema_version']=3;legacy.pop('radius')
    legacy['switch'].pop('next_bridge_port');legacy['switch'].pop('next_if_index')
    for port in legacy['ports'].values():port.pop('authentication')
    for endpoint in legacy['endpoints'].values():
        for source in endpoint['sources']:source.pop('supplicant')
    original=copy.deepcopy(legacy);key=Fernet.generate_key();path=tmp_path/'baseline.db'
    store=Store(str(path),key)
    with store.transaction():store.put('configuration',legacy)
    blob=store.db.execute('SELECT value FROM kv WHERE key=?',('configuration',)).fetchone()[0]
    assert b'synthetic-v3-baseline-community' not in blob and b'synthetic-auth-key' not in blob
    store.close();store=Store(str(path),key)
    try:
        loaded=store.load();assert store.get('configuration')==original
        normalized=loaded.model_dump(mode='json');normalized['schema_version']=3;normalized.pop('radius')
        normalized['switch'].pop('next_bridge_port');normalized['switch'].pop('next_if_index')
        for port in normalized['ports'].values():port.pop('authentication')
        for endpoint in normalized['endpoints'].values():
            for source in endpoint['sources']:source.pop('supplicant')
        assert normalized==original and loaded.schema_version==5
        assert all(port.authentication.control=='force-authorized' for port in loaded.ports.values())
        assert not loaded.radius.servers and not loaded.radius.dynamic_authorization.senders
        assert not loaded.radius.accounting.enabled and not loaded.radius.dynamic_authorization.enabled
        assert all(source.supplicant is None for endpoint in loaded.endpoints.values() for source in endpoint.sources)
        migrated=Engine(loaded,store);await migrated.execute('advance',{'duration_ms':1000})
        assert migrated.state.fdb and not migrated.state.radius_attempts and not migrated.state.radius_sessions
        await migrated.execute('switch-edit',{'location':loaded.switch.location})
        saved=migrated.state.cfg.model_dump(mode='json')
    finally:store.close()
    store=Store(str(path),key)
    try:assert store.load().model_dump(mode='json')==saved and store.get('startup_configuration')['schema_version']==5 and store.get('configuration') is None
    finally:store.close()


async def test_operation_validation_does_not_reparse_untouched_material(configured, store, monkeypatch):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from switchlab.models import Configuration
    from test_engine import set_binding, a, stored_state
    cfg,pid,eid=configured
    cfg.ports[pid].authentication.control="force-authorized"
    cfg.endpoints[eid].active=False
    engine=Engine(cfg,store)
    calls={"configuration":0,"certificate":0,"key":0}
    def tracked(name, original):
        def call(*args,**kwargs):
            calls[name]+=1
            return original(*args,**kwargs)
        return call
    monkeypatch.setattr(Configuration,"model_validate",tracked("configuration",Configuration.model_validate))
    monkeypatch.setattr(x509,"load_pem_x509_certificates",tracked("certificate",x509.load_pem_x509_certificates))
    monkeypatch.setattr(serialization,"load_pem_private_key",tracked("key",serialization.load_pem_private_key))
    for action,payload in [
        ("pause",{}),("resume",{}),("advance",{"duration_ms":100,"automatic":True}),
        ("notification-result",{"notification_id":0,"target_id":"absent","status":"delivered"}),
        ("radius-settings",{"discovery_seconds":4,"nas_ip_address":"192.0.2.4"}),
        ("accounting-settings",{"attempts":2}),("dynamic-settings",{"port":3798}),
        ("switch-edit",{"location":"Elsewhere"}),("port-edit",{"id":pid,"patch":{"alias":"Changed"}}),
        ("endpoint-edit",{"id":eid,"patch":{"name":"Changed"}}),
        ("credential-save",{"label":"Unrelated","community":"synthetic-operation-community"}),
    ]:
        await engine.execute(action,payload)
        assert calls=={"configuration":0,"certificate":0,"key":0}, action
    for request in ([], [set_binding("2.2.1.7.101",a.Integer32(1))],
                    [set_binding("2.2.1.7.101",a.Integer32(2))]):
        async with engine.lock:engine.set_locked(request,["1"])
        assert calls=={"configuration":0,"certificate":0,"key":0}
    before=engine.state;persisted=stored_state(store)
    for action,payload in [("radius-settings",{"nas_identifier":""}),
                           ("accounting-settings",{"interim_seconds":1}),
                           ("dynamic-settings",{"host":"not-an-ip"})]:
        with pytest.raises(ValidationError):await engine.execute(action,payload)
        assert engine.state is before and stored_state(store)==persisted
    assert calls=={"configuration":0,"certificate":0,"key":0}
    identity=next(m for m in cfg.radius.materials.values() if m.kind=="client")
    with pytest.raises(ValidationError):
        await engine.execute("radius-material-save",{"id":identity.id,"private_key":"not-a-key"})
    assert calls=={"configuration":0,"certificate":1,"key":1}
    assert engine.state is before and stored_state(store)==persisted
    # Whole replacement, unlike scalar mutation, still owns recursive validation.
    await engine.execute("import",engine.export())
    assert calls["configuration"]==1 and calls["key"]==2
    await engine.execute("reboot")
    assert calls["configuration"]==2 and calls["key"]==3


@pytest.mark.parametrize("owner",["template","source"])
@pytest.mark.parametrize("method",["tls","peap"])
@pytest.mark.parametrize("mutation",["delete","kind"])
async def test_material_reverse_dependency_includes_inactive_optional_identity(configured,owner,method,mutation):
    from switchlab.models import SupplicantTemplate, SupplicantProfile
    cfg,pid,eid=configured
    cfg.endpoints[eid].active=False
    source=cfg.endpoints[eid].sources[0]
    identity=cfg.radius.materials[source.supplicant.client_identity_id]
    fields=source.supplicant.model_dump()
    fields.update(method=method,username="synthetic",password="synthetic")
    profile=SupplicantProfile.model_validate(fields)
    if owner=="template":
        source.supplicant=None
        template=SupplicantTemplate(label="Unused",profile=profile)
        cfg.radius.templates[template.id]=template
    else:source.supplicant=profile
    engine=Engine(cfg);before=engine.state
    action="radius-material-"+("delete" if mutation=="delete" else "save")
    payload={"id":identity.id}
    if mutation=="kind":payload.update(kind="ca",private_key=None,key_password=None)
    with pytest.raises(ValidationError):await engine.execute(action,payload)
    assert engine.state is before


@pytest.mark.parametrize("family,limit",[("servers",16),("accounting",16),("senders",64),("materials",128),("templates",256)])
async def test_radius_edited_collection_bounds_without_recursive_validation(configured,monkeypatch,family,limit):
    from switchlab.models import Configuration, RadiusServer, DynamicSender, SupplicantTemplate
    cfg,pid,eid=configured
    if family in ("servers","accounting"):
        values=[RadiusServer(id=str(i),label=str(i),address="192.0.2.1",secret="synthetic") for i in range(limit)]
        if family=="servers":cfg.radius.servers=values;action="radius-server-save"
        else:cfg.radius.accounting.targets=values;action="accounting-target-save"
        payload={"id":"extra","label":"Extra","address":"192.0.2.2","secret":"synthetic"}
    elif family=="senders":
        cfg.radius.dynamic_authorization.senders=[DynamicSender(id=str(i),label=str(i),address="192.0.2.1",secret="synthetic",enabled=False) for i in range(limit)]
        action="dynamic-sender-save";payload={"id":"extra","label":"Extra","address":"192.0.2.2","secret":"synthetic"}
    elif family=="materials":
        material=next(m for m in cfg.radius.materials.values() if m.kind=="client")
        for i in range(limit-len(cfg.radius.materials)):
            cfg.radius.materials[str(i)]=material.model_copy(update={"id":str(i)})
        action="radius-material-save";payload={**material.model_dump(),"id":"extra"}
    else:
        cfg.radius.templates={str(i):SupplicantTemplate(id=str(i),label=str(i),profile=cfg.endpoints[eid].sources[0].supplicant) for i in range(limit)}
        action="radius-template-save";payload={"id":"extra","label":"Extra","profile":cfg.endpoints[eid].sources[0].supplicant.model_dump()}
    engine=Engine(cfg);before=engine.state
    def unexpected(*args,**kwargs):pytest.fail("Unrelated full validation")
    monkeypatch.setattr(Configuration,"model_validate",unexpected)
    with pytest.raises(ValidationError) as error:await engine.execute(action,payload)
    assert error.value.errors()[0]["type"]=="too_long" and engine.state is before
    # Replacement at the limit remains legal.
    payload["id"]=next(iter(cfg.radius.materials)) if family=="materials" else "0"
    if family=="materials":payload.update(cfg.radius.materials[payload["id"]].model_dump())
    await engine.execute(action,payload)


def test_resource_projection_shares_redaction_without_helper_audit(configured,store,monkeypatch):
    import switchlab.radius as radius
    from switchlab.models import Community, UsmUser
    cfg,pid,eid=configured
    cfg.ports[pid].authentication.control="force-authorized"
    for credential in [Community(id="community",label="Community",community="synthetic-secret"),
                       UsmUser(id="noauth",label="None",username="one",security_level="noAuthNoPriv"),
                       UsmUser(id="auth",label="Auth",username="two",security_level="authNoPriv",auth_key="synthetic-auth-key"),
                       UsmUser(id="priv",label="Priv",username="three",security_level="authPriv",auth_key="synthetic-auth-key",priv_key="synthetic-priv-key")]:
        cfg.credentials[credential.id]=credential
    calls=[]
    def audit():
        calls.append(None)
        return {"ready":len(calls)==1,"reason":"synthetic"}
    monkeypatch.setattr(radius,"eap_capability",audit)
    with TestClient(create_app(store,cfg)) as client:
        sign_in(client,store)
        full=client.get("/api/v1/state").json()
        assert len(calls)==1 and full["radius"]["eap_capability"]["ready"]
        for family,key in [("switch","switch"),("ports","ports"),("endpoints","endpoints"),("vlans","vlans"),("fdb","fdb"),
                           ("snmp/settings","snmp"),("snmp/credentials","credentials"),("snmp/groups","groups"),
                           ("snmp/views","views"),("notifications/targets","targets")]:
            assert client.get("/api/v1/"+family).json()=={"revision":full["revision"],"data":full[key]}
        for family,ident in [("ports",pid),("endpoints",eid),("vlans","1")]:
            assert client.get(f"/api/v1/{family}/{ident}").json()=={"revision":full["revision"],"data":full[family][ident]}
            assert client.get(f"/api/v1/{family}/missing").status_code==404
        assert client.get("/api/v1/vlans/01").status_code==404 and len(calls)==1
        assert not client.get("/api/v1/state").json()["radius"]["eap_capability"]["ready"] and len(calls)==2


async def test_dynamic_sender_uniqueness_matches_intake_and_scoped_save(store):
    from switchlab.models import Configuration, DynamicSender
    cfg=initial_configuration(1);cfg.paused=True
    cfg.radius.dynamic_authorization.senders=[
        DynamicSender(id="one",label="First",address="192.0.2.4",secret="synthetic-one"),
        DynamicSender(id="two",label="Disabled",address="::ffff:192.0.2.4",secret="synthetic-two",enabled=False),
    ]
    engine=Engine(cfg,store)
    await engine.execute("dynamic-sender-save",{"id":"one","label":"Same identity"})
    before=engine.state;revision=store.get("revision");events=store.events()
    raw=before.cfg.model_dump(mode="json")
    assert {sender["address"] for sender in raw["radius"]["dynamic_authorization"]["senders"]}=={"192.0.2.4"}
    next(sender for sender in raw["radius"]["dynamic_authorization"]["senders"] if sender["id"]=="two")["enabled"]=True
    with pytest.raises(ValidationError,match="Enabled dynamic sender IPs must be distinct"):
        Configuration.model_validate(raw)
    with pytest.raises(ValidationError,match="Enabled dynamic sender IPs must be distinct"):
        await engine.execute("dynamic-sender-save",{"id":"two","enabled":True})
    assert engine.state is before and store.get("revision")==revision and store.events()==events
    await engine.execute("dynamic-sender-save",{"id":"one","enabled":False})
    await engine.execute("dynamic-sender-save",{"id":"two","enabled":True})
    assert [sender.id for sender in engine.state.cfg.radius.dynamic_authorization.senders if sender.enabled]==["two"]


def test_radius_material_delete_names_exact_referencing_objects(configured, store):
    supplied, _, _ = configured
    cfg = initial_configuration(1)
    cfg.paused = True
    materials = list(supplied.radius.materials.values())
    trust = next(m for m in materials if m.kind == "ca")
    client_cert = next(m for m in materials if m.kind == "client")
    with TestClient(create_app(store, cfg)) as client:
        sign_in(client, store)
        for mat in materials:
            assert change(client, "/radius/materials", mat.model_dump()).status_code == 200
        tpl = change(client, "/radius/templates", {
            "label": "Corp EAP-TLS",
            "profile": {
                "method": "tls",
                "identity": "host/ws-01.corp.example",
                "trust_id": trust.id,
                "client_identity_id": client_cert.id,
            },
        })
        assert tpl.status_code == 200
        tid = tpl.json()["id"]
        ep_id = change(client, "/endpoints", {"name": "Workstation 01", "sources": [{"mac": "02:00:00:00:00:44"}]}).json()["id"]
        src_id = client.get("/api/v1/state").json()["endpoints"][ep_id]["sources"][0]["id"]
        assert change(client, f"/endpoints/{ep_id}/supplicant", {"source_id": src_id, "template_id": tid}).status_code == 200
        ca_res = change(client, "/radius/cas", {
            "label": "Lab AD CS",
            "kind": "adcs_certsrv",
            "url": "https://ca.corp.example/certsrv",
            "username": "LAB\\enroll-svc",
            "tls_verify": "trust_bundle",
            "tls_trust_id": trust.id,
        })
        assert ca_res.status_code == 200

        # Deleting the referenced CA cert names endpoint (with MAC), supplicant template, and CA profile.
        del_ca = change(client, f"/radius/materials/{trust.id}", method="DELETE")
        assert del_ca.status_code == 422
        ca_msg = del_ca.json()["detail"][0]["message"]
        assert f'Cannot delete "{trust.label}"' in ca_msg
        assert 'endpoint "Workstation 01" (02:00:00:00:00:44, Trust CA)' in ca_msg
        assert 'supplicant template "Corp EAP-TLS" (Trust CA)' in ca_msg
        assert 'certificate authority "Lab AD CS" (TLS trust)' in ca_msg

        # Deleting the referenced client cert names endpoint and template with Client cert role.
        del_client = change(client, f"/radius/materials/{client_cert.id}", method="DELETE")
        assert del_client.status_code == 422
        client_msg = del_client.json()["detail"][0]["message"]
        assert 'endpoint "Workstation 01" (02:00:00:00:00:44, Client cert)' in client_msg
        assert 'supplicant template "Corp EAP-TLS" (Client cert)' in client_msg

        # Unrelated template/endpoint save with nonexistent trust_id still reports the standard save message.
        bad_save = change(client, f"/endpoints/{ep_id}/supplicant", {"source_id": src_id, "profile": {"trust_id": "missing"}})
        assert bad_save.status_code == 422
        assert "Select an existing RADIUS trust bundle" in bad_save.json()["detail"][0]["message"]


def test_compose_configuration_defaults_additive_dynamic_authorization_flags():
    from switchlab.storage import compose_configuration, split_configuration
    cfg = initial_configuration(2)
    cfg.radius.dynamic_authorization.enabled = True
    lab, startup = split_configuration(cfg)
    # Simulate an existing persisted DB saved before require_event_timestamp / require_message_authenticator existed.
    startup["radius"]["dynamic_authorization"].pop("require_event_timestamp")
    startup["radius"]["dynamic_authorization"].pop("require_message_authenticator")
    loaded = compose_configuration(lab, startup)
    assert loaded.radius.dynamic_authorization.enabled is True
    assert loaded.radius.dynamic_authorization.require_event_timestamp is False
    assert loaded.radius.dynamic_authorization.require_message_authenticator is False


@pytest.mark.asyncio
async def test_stored_db_backward_compatibility_across_all_models(configured, tmp_path):
    """Frozen historical DB snapshot (a796343 schema) covering every persisted model.

    IMPORTANT: NEVER add newly-introduced model fields to the frozen `lab` or `startup`
    dicts below! If adding a field to any persisted Pydantic model causes this test to
    fail with `ValueError: Invalid stored configuration fragment`, add its
    backward-compatible `.setdefault(...)` in `switchlab/storage.py:compose_configuration()`
    (and `switchlab/topology.py` `lab_catalog` loading if applicable) instead.
    """
    from cryptography.fernet import Fernet
    from switchlab.storage import Store, compose_configuration

    supplied, _pid, _eid = configured
    trust = next(m for m in supplied.radius.materials.values() if m.kind == "ca")
    client_mat = next(m for m in supplied.radius.materials.values() if m.kind == "client")

    port_id = "11111111-1111-4111-8111-111111111111"
    ep_id = "22222222-2222-4222-8222-222222222222"
    src_tls_id = "33333333-3333-4333-8333-333333333333"
    src_peap_id = "44444444-4444-4444-8444-444444444444"
    ca_mat_id = "55555555-5555-4555-8555-555555555555"
    cli_mat_id = "66666666-6666-4666-8666-666666666666"
    tpl_tls_id = "77777777-7777-4777-8777-777777777777"
    tpl_peap_id = "88888888-8888-4888-8888-888888888888"

    # Frozen literal a796343 `lab_configuration` shape (pre-CoA toggles, pre-TTLS/TEAP).
    frozen_lab = {
        "switch": {
            "id": "97a383ba-2756-4ede-8c8a-6cc12ae83aa6",
            "port_count": 1,
            "next_bridge_port": 2,
            "next_if_index": 102,
            "base_mac": "02:00:00:00:00:01",
            "description": "Generic Ethernet switch management simulation",
            "fdb_limit": 16384,
            "endpoint_limit": 10000,
            "source_limit": 40000,
            "powered_on": True,
        },
        "ports": {
            port_id: {
                "id": port_id,
                "if_index": 101,
                "bridge_port": 1,
                "name": "Ethernet1",
                "mode": "direct",
                "shared_partner": False,
                "forced_down": False,
                "speed": 1000000000,
                "mtu": 1500,
            },
        },
        "radius": {
            "materials": {
                ca_mat_id: {
                    "id": ca_mat_id,
                    "label": "Frozen Root CA",
                    "kind": "ca",
                    "certificate": trust.certificate,
                    "private_key": None,
                    "key_password": None,
                    "csr": None,
                    "csr_subject": None,
                    "key_type": None,
                    "endpoint_id": None,
                    "enrollment_ca_id": None,
                    "enrollment_request_id": None,
                    "enrollment_template": None,
                    "enrollment_status": None,
                },
                cli_mat_id: {
                    "id": cli_mat_id,
                    "label": "Frozen Client Cert",
                    "kind": "client",
                    "certificate": client_mat.certificate,
                    "private_key": client_mat.private_key,
                    "key_password": client_mat.key_password,
                    "csr": None,
                    "csr_subject": None,
                    "key_type": None,
                    "endpoint_id": None,
                    "enrollment_ca_id": None,
                    "enrollment_request_id": None,
                    "enrollment_template": None,
                    "enrollment_status": None,
                },
            },
            "templates": {
                tpl_tls_id: {
                    "id": tpl_tls_id,
                    "label": "Frozen TLS Template",
                    "revision": 1,
                    "profile": {
                        "method": "tls",
                        "identity": "host/ws-01.corp.example",
                        "username": "",
                        "password": None,
                        "trust_id": ca_mat_id,
                        "client_identity_id": cli_mat_id,
                        "server_name": "radius.corp.example",
                    },
                },
                tpl_peap_id: {
                    "id": tpl_peap_id,
                    "label": "Frozen PEAP Template",
                    "revision": 1,
                    "profile": {
                        "method": "peap",
                        "identity": "anon@corp.example",
                        "username": "alice",
                        "password": "frozen-peap-password",
                        "trust_id": ca_mat_id,
                        "client_identity_id": None,
                        "server_name": None,
                    },
                },
            },
            "certificate_authorities": {
                "ca-1": {
                    "id": "ca-1",
                    "label": "Frozen Web AD CS",
                    "kind": "adcs_certsrv",
                    "url": "https://ca.corp.example/certsrv",
                    "auth_mode": "ntlm",
                    "username": "LAB\\svc",
                    "password": None,
                    "default_template": None,
                    "tls_verify": "trust_bundle",
                    "tls_trust_id": ca_mat_id,
                    "timeout_seconds": 15.0,
                    "ca_name": None,
                    "ldap_host": None,
                    "ldap_port": None,
                    "ldap_transport": None,
                },
            },
        },
        "endpoints": {
            ep_id: {
                "id": ep_id,
                "name": "Frozen Workstation",
                "active": True,
                "revision": 1,
                "metadata": {"role": "fixture"},
                "sources": [
                    {
                        "id": src_tls_id,
                        "mac": "02:00:00:00:00:44",
                        "tag": "untagged",
                        "ip_address": "192.0.2.44",
                        "target_ip": None,
                        "initial_delay_ms": 100,
                        "interval_ms": 1000,
                        "octets": 64,
                        "supplicant": {
                            "method": "tls",
                            "identity": "host/ws-01.corp.example",
                            "username": "",
                            "password": None,
                            "trust_id": ca_mat_id,
                            "client_identity_id": cli_mat_id,
                            "server_name": "radius.corp.example",
                        },
                    },
                    {
                        "id": src_peap_id,
                        "mac": "02:00:00:00:00:45",
                        "tag": 20,
                        "ip_address": None,
                        "target_ip": None,
                        "initial_delay_ms": 100,
                        "interval_ms": 1000,
                        "octets": 64,
                        "supplicant": {
                            "method": "peap",
                            "identity": "anon@corp.example",
                            "username": "alice",
                            "password": "frozen-peap-password",
                            "trust_id": ca_mat_id,
                            "client_identity_id": None,
                            "server_name": None,
                        },
                    },
                ],
            },
        },
        "attachments": {ep_id: port_id},
        "paused": True,
    }

    # Frozen literal a796343 `startup_configuration` shape (pre-CoA toggles).
    frozen_startup = {
        "schema_version": 5,
        "radius": {
            "response_timeout_seconds": 3,
            "attempts": 3,
            "exchange_timeout_seconds": 60,
            "failed_cycle_retry_seconds": 60,
            "discovery_seconds": 3,
            "reauthentication_seconds": 0,
            "inactivity_seconds": 0,
            "nas_identifier": None,
            "nas_ip_address": None,
            "mab_case": "lower",
            "mab_separator": "",
            "station_case": "upper",
            "station_separator": "-",
            "accept_non_rfc_attributes": True,
            "accounting": {
                "enabled": False,
                "response_timeout_seconds": 3,
                "attempts": 3,
                "retry_backoff_seconds": 1,
                "interim_seconds": None,
                "targets": [
                    {
                        "id": "acct-1",
                        "label": "Acct",
                        "enabled": True,
                        "address": "192.0.2.11",
                        "port": 1813,
                        "secret": "frozen-acct-secret",
                        "source_address": None,
                    },
                ],
            },
            "dynamic_authorization": {
                "enabled": False,
                "host": "127.0.0.1",
                "port": 3799,
                "senders": [
                    {
                        "id": "das-1",
                        "label": "CoA",
                        "enabled": True,
                        "address": "192.0.2.12",
                        "secret": "frozen-coa-secret",
                    },
                ],
            },
            "servers": [
                {
                    "id": "srv-1",
                    "label": "Auth",
                    "enabled": True,
                    "address": "192.0.2.10",
                    "port": 1812,
                    "secret": "frozen-auth-secret",
                    "source_address": None,
                },
            ],
        },
        "switch": {
            "name": "Frozen Switch",
            "contact": "",
            "location": "",
            "identity": {
                "sys_descr": "Generic SNMP Switch Emulator",
                "sys_object_id": None,
            },
            "management_ip": None,
            "lldp_enabled": True,
            "legacy_vlan": 1,
            "aging_seconds": 300,
            "arp_aging_seconds": 300,
            "queue_limit": 1024,
        },
        "ports": {
            port_id: {
                "alias": "Access 1",
                "admin_up": True,
                "pvid": 1,
                "admitted": [1, 20],
                "untagged": [1],
                "forbidden": [],
                "link_notifications": True,
                "lldp_mode": "txAndRx",
                "authentication": {
                    "control": "force-authorized",
                    "method": "dot1x-mab",
                    "host_mode": "single-host",
                    "fallback_no_supplicant": True,
                    "fallback_reject": False,
                },
            },
        },
        "vlans": {
            "1": {"vid": 1, "name": "Default", "fdb_id": 1001, "svi_ip": None},
            "20": {"vid": 20, "name": "Corp", "fdb_id": 1020, "svi_ip": "192.0.2.1"},
        },
        "snmp": {"enabled": False, "host": "127.0.0.1", "port": 161, "max_varbinds": 256},
        "views": {
            "all": {"id": "all", "name": "iso", "includes": ["1"]},
            "internet": {"id": "internet", "name": "internet", "includes": ["1.3.6.1"]},
            "interfaces": {"id": "interfaces", "name": "Identity and interfaces", "includes": ["1.3.6.1.2.1.1"]},
        },
        "credentials": {
            "c2c": {
                "label": "RO",
                "version": "2c",
                "username": "",
                "security_level": "noAuthNoPriv",
                "auth_protocol": "sha256",
                "priv_protocol": "aes128",
                "community": "frozen-community",
                "auth_key": None,
                "priv_key": None,
                "id": "c2c",
                "enabled": True,
                "polling": {"enabled": False, "view_id": "all", "networks": []},
                "writing": {"enabled": False, "view_id": None, "networks": []},
            },
            "c3": {
                "label": "Admin",
                "version": "3",
                "username": "admin",
                "security_level": "authPriv",
                "auth_protocol": "sha256",
                "priv_protocol": "aes128",
                "community": None,
                "auth_key": "frozen-auth-key-123",
                "priv_key": "frozen-priv-key-123",
                "id": "c3",
                "enabled": True,
                "group_id": "g1",
            },
        },
        "groups": {
            "g1": {
                "id": "g1",
                "label": "Ops",
                "minimum_security_level": "authPriv",
                "polling": {"enabled": False, "view_id": "all", "networks": []},
                "writing": {"enabled": False, "view_id": None, "networks": []},
            },
        },
        "targets": {
            "t1": {
                "id": "t1",
                "address": "192.0.2.20",
                "port": 162,
                "credential_id": "c2c",
                "enabled": True,
                "types": ["linkUp", "linkDown", "coldStart"],
                "source_address": None,
            },
        },
        "static_arp": {
            "eb3cf6cb-4e4a-44bd-83fd-82720e7e70fe": {
                "id": "eb3cf6cb-4e4a-44bd-83fd-82720e7e70fe",
                "ip_address": "192.0.2.9",
                "mac": "02:00:00:00:00:99",
                "vid": 20,
                "port_id": port_id,
            },
        },
    }

    # 1. Direct compose_configuration() check across every persisted model.
    composed = compose_configuration(frozen_lab, frozen_startup)
    assert composed.switch.name == "Frozen Switch"
    assert composed.radius.dynamic_authorization.require_event_timestamp is False
    assert composed.radius.dynamic_authorization.require_message_authenticator is False
    assert composed.radius.templates[tpl_tls_id].profile.method == "tls"
    assert composed.radius.templates[tpl_peap_id].profile.password == "frozen-peap-password"
    assert composed.endpoints[ep_id].sources[0].supplicant.client_identity_id == cli_mat_id

    # 2. Boot Engine directly + reboot against a persisted single-switch SQLite DB.
    db_v1 = tmp_path / "frozen_single.db"
    key = Fernet.generate_key()
    store_v1 = Store(str(db_v1), key)
    try:
        with store_v1.transaction():
            store_v1.put("configuration_format", 2)
            store_v1.put("lab_configuration", copy.deepcopy(frozen_lab))
            store_v1.put("startup_configuration", copy.deepcopy(frozen_startup))
            store_v1.put("startup_revision", 1)
        loaded_v1 = store_v1.load()
        eng = Engine(loaded_v1, store_v1)
        await eng.execute("reboot")
        assert eng.state.cfg.switch.name == "Frozen Switch"
    finally:
        store_v1.close()

    # 3. Boot full Topology / FastAPI app + HTTP /switch/reboot against a persisted multi-switch DB.
    db_v2 = tmp_path / "frozen_topology.db"
    store_v2 = Store(str(db_v2), key)
    try:
        sw = store_v2.scoped("sw-1")
        with store_v2.transaction():
            store_v2.put("topology", {
                "schema_version": 2,
                "initialized": True,
                "paused": True,
                "revision": 1,
                "configuration_revision": 1,
                "switches": ["sw-1"],
                "links": {},
            })
            store_v2.put("lab_catalog", {
                "materials": copy.deepcopy(frozen_lab["radius"]["materials"]),
                "templates": copy.deepcopy(frozen_lab["radius"]["templates"]),
                "endpoints": copy.deepcopy(frozen_lab["endpoints"]),
                "certificate_authorities": copy.deepcopy(frozen_lab["radius"]["certificate_authorities"]),
            })
            store_v2.put("lab_idempotency", {})
            sw.put("configuration_format", 2)
            sw.put("lab_configuration", copy.deepcopy(frozen_lab))
            sw.put("startup_configuration", copy.deepcopy(frozen_startup))
            sw.put("startup_revision", 1)
    finally:
        store_v2.close()

    reopened = Store(str(db_v2), key)
    try:
        with TestClient(create_app(reopened)) as client:
            sign_in(client, reopened)
            state = client.get("/api/v1/state").json()
            assert state["switch"]["name"] == "Frozen Switch"
            assert state["radius"]["dynamic_authorization"]["require_event_timestamp"] is False
            assert state["radius"]["templates"][tpl_peap_id]["profile"]["has_password"] is True
            assert change(client, "/switch/reboot").status_code == 200
            after = client.get("/api/v1/state").json()
            assert after["endpoints"][ep_id]["sources"][1]["supplicant"]["has_password"] is True
    finally:
        reopened.close()


