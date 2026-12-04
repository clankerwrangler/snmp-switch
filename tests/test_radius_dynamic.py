import asyncio,base64,copy,hashlib,json,sqlite3
import pytest
from switchlab.engine import Engine,AccessSession
from switchlab.models import initial_configuration,DynamicSender,Vlan,Port
from switchlab.radius import Authorization,NasIdentity,DynamicListener,packet_attributes
from test_radius_codec import signed_request,signed_response,SECRET

MAC='02:00:00:00:00:11'
class Transport:
    def __init__(self):self.messages=[];self.closed=False
    def sendto(self,packet,peer):self.messages.append((bytes(packet),peer))
    def close(self):self.closed=True


def configured_engine(store=None):
    cfg=initial_configuration(1);cfg.paused=True
    pid=next(iter(cfg.ports));cfg.ports[pid].mode='shared';cfg.ports[pid].shared_partner=True;cfg.ports[pid].authentication.control='auto'
    cfg.vlans[20]=Vlan(vid=20,name='Dynamic',fdb_id=1020)
    cfg.radius.dynamic_authorization.enabled=True
    sender=DynamicSender(label='Synthetic sender',address='192.0.2.4',secret=SECRET.decode());cfg.radius.dynamic_authorization.senders=[sender]
    engine=Engine(cfg,store);wall=[1000.0];elapsed=[10.0];engine.dynamic.wall=lambda:wall[0];engine.dynamic.clock=lambda:elapsed[0]
    session=AccessSession('session-one',pid,MAC,'mab',Authorization(1,'port-default'),nas_identity=NasIdentity(b'Switch Lab'),user_name=b'user')
    engine.state.radius_sessions[(pid,MAC)]=session
    protocol=DynamicListener(engine.dynamic,engine.dynamic.binding());protocol.transport=Transport();engine.dynamic.protocol=protocol
    return engine,protocol,pid,sender,wall,elapsed


def request(values=(),code=43,identifier=7,timestamp=1000):
    return signed_request(code,identifier,((31,MAC.encode()),*values,(55,timestamp.to_bytes(4,'big'))),secret=SECRET)


async def send(engine,protocol,packet,peer=('192.0.2.4',40000)):
    before=len(protocol.transport.messages)
    engine.dynamic.receive(protocol,packet,peer)
    tasks=[item['task'] for item in engine.dynamic.pending.values()]
    if tasks:await asyncio.gather(*tasks)
    return [data for data,address in protocol.transport.messages[before:]]


def vlan(vid=20):return ((64,(13).to_bytes(4,'big')),(65,(6).to_bytes(4,'big')),(81,str(vid).encode()))


@pytest.mark.asyncio
async def test_authenticated_atomic_coa_persists_before_reply_and_replays_without_effect(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    packet=request(vlan()+((24,b'private-state'),(33,b'proxy')))
    messages=await send(engine,protocol,packet);assert len(messages)==1 and messages[0][0]==44
    assert engine.state.session_vid(engine.state.radius_sessions[(pid,MAC)])==20
    assert len(store.radius_decisions())==1 and not engine.dynamic.pending
    expected=signed_response(packet,44,((24,b'private-state'),(33,b'proxy')),ma=True,secret=SECRET)
    assert messages[0]==expected
    before=engine.state
    messages2=await send(engine,protocol,packet+b'ignored-padding')
    assert messages2==messages and engine.state is before
    assert b'private-state' not in bytes(store.db.execute('SELECT value FROM radius_das').fetchone()[0])
    assert 'private-state' not in json.dumps(engine.snapshot())


@pytest.mark.parametrize("last_activity,idle_timeout,expected_deadline", [
    (40_000, 5, 45_000), (None, 5, 6_000), (0, 5, 5_000),
    (1_000, 0, 1_000), (None, None, 51_000),
])
async def test_coa_idle_expiry_uses_committed_policy_and_actual_activity(store, last_activity, idle_timeout, expected_deadline):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    engine.state.cfg.radius.inactivity_seconds=50
    engine.state.sim_ms=40_000 if last_activity==40_000 else 2_000
    key=(pid,MAC);session=engine.state.radius_sessions[key]
    session.last_activity_ms=last_activity;session.idle_origin_ms=1_000
    fields=() if idle_timeout is None else ((28,idle_timeout.to_bytes(4,"big")),)
    # The lease is rebased by CoA, but changing policy must not refresh activity.
    packet=request(vlan()+fields+((27,(60).to_bytes(4,"big")),))
    now=engine.state.sim_ms
    assert await send(engine,protocol,packet)==[signed_response(packet,44,ma=True,secret=SECRET)]
    if expected_deadline>now:
        current=engine.state.radius_sessions[key]
        assert current.policy.idle_timeout==idle_timeout and current.lease_deadline_ms==now+60_000
        assert current.last_activity_ms==last_activity and current.idle_origin_ms==1_000
        await engine.execute("advance",{"duration_ms":expected_deadline-now-1})
        assert key in engine.state.radius_sessions
        await engine.execute("advance",{"duration_ms":1})
    assert key not in engine.state.radius_sessions
    ended=next(event for event in reversed(engine.state.events) if event["kind"]=="authentication-ended")
    assert ended["reason"]=="idle-timeout" and ended["simulation_ms"]==max(now,expected_deadline)


@pytest.mark.asyncio
async def test_nak_preserves_all_runtime_and_valid_or_malformed_state(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    engine.state.cfg.radius.accept_non_rfc_attributes=False
    for i,fields in enumerate([((24,b'a'),(24,b'b')),((24,b''),),((24,b'valid'),(11,b'unsupported'))]):
        packet=request(fields+((33,b'proxy'),),identifier=20+i)
        before=engine.state;revision=store.get('revision');messages=await send(engine,protocol,packet)
        assert messages[0][0]==45 and engine.state is before and store.get('revision')==revision
        _,attrs=packet_attributes(messages[0]);cause=int.from_bytes(next(v for k,v in attrs if k==101),'big')
        assert cause==(401 if i==2 else 404)
        assert [v for k,v in attrs if k==24]==([b'valid'] if i==2 else [])
        assert [v for k,v in attrs if k==33]==[b'proxy']


@pytest.mark.asyncio
async def test_inflight_duplicate_joins_one_reservation(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);packet=request(vlan())
    await engine.lock.acquire()
    try:
        engine.dynamic.receive(protocol,packet,('192.0.2.4',40000))
        engine.dynamic.receive(protocol,packet+b'padding',('192.0.2.4',40000))
        assert len(engine.dynamic.pending)==1 and not protocol.transport.messages
    finally:engine.lock.release()
    await asyncio.gather(*(item['task'] for item in engine.dynamic.pending.values()))
    assert len(protocol.transport.messages)==1 and len(engine.dynamic.cache)==1


@pytest.mark.asyncio
async def test_sender_secret_aba_keeps_old_fingerprint_retired(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);packet=request(code=40)
    engine.dynamic.receive(protocol,packet,('192.0.2.4',40000))
    await engine.execute('dynamic-sender-save',{'id':sender.id,'secret':'replacement'})
    await engine.execute('dynamic-sender-save',{'id':sender.id,'secret':SECRET.decode()})
    if engine.dynamic.pending:await asyncio.gather(*(item['task'] for item in engine.dynamic.pending.values()))
    assert engine.state.radius_sessions and not protocol.transport.messages
    assert len(engine.dynamic.cache)==1 and len(store.radius_decisions())==1
    before=engine.state;assert await send(engine,protocol,packet+b'padding')==[] and engine.state is before


@pytest.mark.asyncio
async def test_restart_cached_disconnect_cannot_remove_replacement(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);packet=request(code=40)
    first=await send(engine,protocol,packet);assert first[0][0]==41 and not engine.state.radius_sessions
    restored=Engine(store.load(),store);restored.dynamic.wall=lambda:1001.;restored.dynamic.clock=lambda:11.
    replacement=AccessSession('replacement',pid,MAC,'mab',Authorization(1,'port-default'),nas_identity=NasIdentity(b'Switch Lab'))
    restored.state.radius_sessions[(pid,MAC)]=replacement
    p=DynamicListener(restored.dynamic,restored.dynamic.binding());p.transport=Transport();restored.dynamic.protocol=p
    before=restored.state;assert await send(restored,p,packet)==first
    assert restored.state is before and restored.state.radius_sessions[(pid,MAC)].id=='replacement'


@pytest.mark.asyncio
async def test_timestamp_equality_future_retention_and_backward_clock(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);packet=request(identifier=1,timestamp=1300)
    first=await send(engine,protocol,packet);assert first and len(engine.dynamic.cache)==1
    wall[0]=1600.;elapsed[0]=610.;assert await send(engine,protocol,packet)==first
    wall[0]=1600.1;elapsed[0]=610.1;await engine.dynamic.prune()
    assert not engine.dynamic.cache and store.get('radius_replay_high_water')>=1600.1
    wall[0]=1400.;before=engine.state;assert not engine.dynamic.clock_safe()
    assert await send(engine,protocol,packet)==[] and engine.state is before
    await engine.execute('switch-edit',{'location':'unrelated service remains usable'})
    assert engine.state.cfg.switch.location=='unrelated service remains usable'
    wall[0]=1600.1;assert engine.dynamic.clock_safe()
    assert await send(engine,protocol,packet)==[]


@pytest.mark.asyncio
async def test_invalid_source_integrity_time_never_allocate_or_match(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);before=engine.state
    packet=request();bad=packet[:-1]+bytes((packet[-1]^1,))
    assert await send(engine,protocol,packet,peer=('192.0.2.6',40000))==[]
    assert await send(engine,protocol,bad)==[]
    assert await send(engine,protocol,request(timestamp=699))==[]
    assert await send(engine,protocol,request(timestamp=1301))==[]
    assert not engine.dynamic.cache and not engine.dynamic.pending and engine.state is before


@pytest.mark.asyncio
async def test_real_sql_failure_has_no_ack_effect_or_receipt(store,monkeypatch):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);before=engine.state
    original=store._radius_metadata
    def fail(changes):
        original(changes)
        raise sqlite3.OperationalError('synthetic post-insert failure')
    monkeypatch.setattr(store,'_radius_metadata',fail)
    assert await send(engine,protocol,request(vlan()))==[]
    assert engine.state is before and not engine.dynamic.cache and not store.radius_decisions()
    assert not store.db.in_transaction and not store.fault_reason


@pytest.mark.asyncio
async def test_expired_pending_reservation_never_gets_a_new_lifetime(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    packet=request(vlan(),timestamp=1300)
    await engine.lock.acquire()
    engine.dynamic.receive(protocol,packet,('192.0.2.4',40000))
    task=next(iter(engine.dynamic.pending.values()))['task']
    wall[0]=1600.1;elapsed[0]=610.1;wall[0]=1000.
    engine.lock.release();await task
    assert not protocol.transport.messages
    before=engine.state
    assert await send(engine,protocol,packet)==[] and engine.state is before
    assert store.get('radius_replay_high_water')>1600 and not engine.dynamic.clock_safe()


@pytest.mark.asyncio
async def test_failed_expired_reservation_retirement_keeps_ownership(store,monkeypatch):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store);packet=request(timestamp=1300)
    await engine.lock.acquire();engine.dynamic.receive(protocol,packet,('192.0.2.4',40000))
    task=next(iter(engine.dynamic.pending.values()))['task'];elapsed[0]=610.1
    original=store._radius_metadata
    def fail(changes):original(changes);raise sqlite3.OperationalError('synthetic retirement failure')
    monkeypatch.setattr(store,'_radius_metadata',fail)
    engine.lock.release();await task
    assert len(engine.dynamic.pending)==1 and not engine.dynamic.cache and not store.db.in_transaction
    assert await send(engine,protocol,packet)==[]
    monkeypatch.setattr(store,'_radius_metadata',original)
    await engine.dynamic.prune()
    assert not engine.dynamic.pending and store.get('radius_replay_high_water')>1600


@pytest.mark.asyncio
async def test_failed_close_retirement_still_stops_listener_and_handlers(store,monkeypatch):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    await engine.lock.acquire()
    engine.dynamic.receive(protocol,request(code=40),('192.0.2.4',40000))
    pending_task=next(iter(engine.dynamic.pending.values()))['task']
    def fail(changes):raise sqlite3.OperationalError('synthetic retirement failure')
    monkeypatch.setattr(store,'_radius_metadata',fail)
    engine.lock.release()
    # The failure stays visible, but the listener and the waiting handler still stop;
    # the reservation stays for a later close to save.
    with pytest.raises(sqlite3.OperationalError):await engine.dynamic.close()
    assert protocol.transport.closed and engine.dynamic.protocol is None
    assert pending_task.done() and len(engine.dynamic.pending)==1 and not protocol.transport.messages


@pytest.mark.asyncio
async def test_closing_pending_request_retains_tombstone_before_waiter_removal(store):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    packet=request(code=40)
    await engine.lock.acquire()
    engine.dynamic.receive(protocol,packet,('192.0.2.4',40000))
    pending_task=next(iter(engine.dynamic.pending.values()))['task']
    await asyncio.sleep(0)  # The handler waits ahead of close_dynamic on the lock.
    closing=asyncio.create_task(engine.dynamic.close())
    await asyncio.sleep(0)
    engine.lock.release()
    await closing
    assert protocol.transport.closed and pending_task.done() and not engine.dynamic.pending
    assert engine.state.radius_sessions and not protocol.transport.messages
    assert len(store.radius_decisions())==1
    restored=Engine(engine.state.cfg,store);restored.dynamic.wall=lambda:1001.;restored.dynamic.clock=lambda:11.
    restored.state.radius_sessions[(pid,MAC)]=AccessSession('replacement',pid,MAC,'mab',Authorization(1,'port-default'),nas_identity=NasIdentity(b'Switch Lab'))
    new_protocol=DynamicListener(restored.dynamic,restored.dynamic.binding());new_protocol.transport=Transport();restored.dynamic.protocol=new_protocol
    before=restored.state
    assert await send(restored,new_protocol,packet)==[] and restored.state is before


@pytest.mark.asyncio
async def test_full_replay_cache_drops_new_work_without_evicting_cached_reply(store,monkeypatch):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    packet=request(vlan());first=await send(engine,protocol,packet)
    original=next(iter(engine.dynamic.cache));record=engine.dynamic.cache[original]
    for i in range(4095):engine.dynamic.cache[f'{i:064x}']={**record,'response':None}
    assert len(engine.dynamic.cache)==4096
    def forbidden(*args,**kwargs):raise AssertionError('Cache-full input must not reach session matching')
    monkeypatch.setattr('switchlab.radius.plan_dynamic_request',forbidden)
    before=engine.state
    assert await send(engine,protocol,request(code=40,identifier=8))==[]
    assert engine.dynamic.drops['cache-full']==1 and not engine.dynamic.pending and engine.state is before
    assert await send(engine,protocol,packet)==first and engine.state is before
    assert engine.dynamic.cache[original] is record and len(engine.dynamic.cache)==4096


@pytest.mark.asyncio
async def test_failed_close_retirement_preserves_reservation_until_successful_retry(store,monkeypatch):
    engine,protocol,pid,sender,wall,elapsed=configured_engine(store)
    await engine.lock.acquire();engine.dynamic.receive(protocol,request(code=40),('192.0.2.4',40000))
    await asyncio.sleep(0)
    original=store._radius_metadata
    def fail(changes):original(changes);raise sqlite3.OperationalError('synthetic close retirement failure')
    monkeypatch.setattr(store,'_radius_metadata',fail)
    closing=asyncio.create_task(engine.dynamic.close());await asyncio.sleep(0);engine.lock.release()
    with pytest.raises(sqlite3.OperationalError):await closing
    assert not store.db.in_transaction and not store.fault_reason
    assert len(engine.dynamic.pending)==1 and not store.radius_decisions()
    assert not protocol.transport.messages and engine.state.radius_sessions
    monkeypatch.setattr(store,'_radius_metadata',original)
    await engine.dynamic.close()
    assert not engine.dynamic.pending and len(store.radius_decisions())==1 and protocol.transport.closed


@pytest.mark.asyncio
@pytest.mark.parametrize("restore", ["process", "reboot"])
async def test_startup_trust_restore_keeps_durable_replay_and_new_generation(store, restore):
    engine,protocol,pid,sender,wall,elapsed = configured_engine(store)
    packet=request(code=40)
    first=await send(engine,protocol,packet)
    assert first[0][0] == 41
    receipt=copy.deepcopy(store.radius_decisions())
    first_generation=engine.dynamic.generations[sender.id]["generation"]
    with store.transaction():
        store.put("admin_hash","synthetic-manager-hash")
        store.put("engine_identity","40000102030405060708090a0b")
        store.put("engine_boots",9)
    await engine.execute("dynamic-sender-save",{"id":sender.id,"secret":"unsaved-trust"})
    middle_generation=engine.dynamic.generations[sender.id]["generation"]
    assert first_generation != middle_generation
    highwater=store.get("radius_replay_high_water",0)
    if restore == "process":
        engine=Engine(store.load(),store);engine.dynamic.wall=lambda:1001.;engine.dynamic.clock=lambda:11.
    else: await engine.execute("reboot")
    assert engine.dynamic.generations[sender.id]["generation"] not in (first_generation,middle_generation)
    assert engine.state.cfg.radius.dynamic_authorization.senders[0].secret == SECRET.decode()
    assert store.radius_decisions() == receipt and store.get("radius_replay_high_water",0) >= highwater
    assert store.get("admin_hash") == "synthetic-manager-hash" and store.get("engine_boots") == 9
    assert store.get("engine_identity") == "40000102030405060708090a0b"
    replacement=AccessSession("replacement",pid,MAC,"mab",Authorization(1,"port-default"),nas_identity=NasIdentity(b"Switch Lab"))
    engine.state.radius_sessions[(pid,MAC)] = replacement
    p=DynamicListener(engine.dynamic,engine.dynamic.binding());p.transport=Transport();engine.dynamic.protocol=p
    before=engine.state
    assert await send(engine,p,packet) == [] and engine.state is before
    assert engine.state.radius_sessions[(pid,MAC)].id == "replacement"


def request_opts(values=(), *, code=43, identifier=7, timestamp=1000, ma=True):
    attrs = ((31, MAC.encode()), *values)
    if timestamp is not None:
        attrs = (*attrs, (55, timestamp.to_bytes(4, "big")))
    return signed_request(code, identifier, attrs, ma=ma, secret=SECRET)


@pytest.mark.asyncio
async def test_optional_event_timestamp_and_message_authenticator_default_and_strict_toggles(store):
    from switchlab.models import DynamicOptions
    defaults = DynamicOptions()
    assert defaults.require_event_timestamp is False
    assert defaults.require_message_authenticator is False

    engine, protocol, pid, sender, wall, elapsed = configured_engine(store)
    assert engine.state.cfg.radius.dynamic_authorization.require_event_timestamp is False
    assert engine.state.cfg.radius.dynamic_authorization.require_message_authenticator is False

    # 1. Default permissive mode: omit Event-Timestamp -> accepted, cached, replayed, and expires at +300s.
    no_ts = request_opts(vlan(), code=43, identifier=11, timestamp=None, ma=True)
    first = await send(engine, protocol, no_ts)
    assert len(first) == 1 and first[0][0] == 44
    assert engine.state.session_vid(engine.state.radius_sessions[(pid, MAC)]) == 20
    assert len(engine.dynamic.cache) == 1
    before = engine.state
    assert await send(engine, protocol, no_ts + b"pad") == first and engine.state is before

    # Replay cache expires after wall+300 / clock+300 and still enforces clock safety.
    wall[0] = 1300.0; elapsed[0] = 310.0
    assert await send(engine, protocol, no_ts) == first
    wall[0] = 1300.1; elapsed[0] = 310.1
    await engine.dynamic.prune()
    assert not engine.dynamic.cache and store.get("radius_replay_high_water") >= 1300.1
    wall[0] = 1200.0
    assert not engine.dynamic.clock_safe()
    assert await send(engine, protocol, request_opts(code=40, identifier=12, timestamp=None, ma=False)) == []
    assert engine.dynamic.drops.get("clock-unsafe", 0) == 1
    wall[0] = 1301.0; elapsed[0] = 311.0

    # 2. Default permissive mode: omit Message-Authenticator only, then omit both (Disconnect).
    no_ma = request_opts(vlan(20), code=43, identifier=13, timestamp=1301, ma=False)
    res_no_ma = await send(engine, protocol, no_ma)
    assert len(res_no_ma) == 1 and res_no_ma[0][0] == 44

    # 3. Even with both toggles off, present stale Event-Timestamp or bad Message-Authenticator is rejected.
    stale_drops_before = engine.dynamic.drops.get("timestamp-window", 0)
    assert await send(engine, protocol, request_opts(code=43, identifier=14, timestamp=900, ma=False)) == []
    assert engine.dynamic.drops.get("timestamp-window", 0) == stale_drops_before + 1

    invalid_before = engine.dynamic.drops.get("invalid-packet", 0)
    bad_ma = request_opts(code=43, identifier=15, timestamp=None, ma=True)
    tampered_ma = bad_ma[:-1] + bytes([bad_ma[-1] ^ 1])
    resigned_bad_ma = tampered_ma[:4] + hashlib.md5(tampered_ma[:4] + bytes(16) + tampered_ma[20:] + SECRET).digest() + tampered_ma[20:]
    assert await send(engine, protocol, resigned_bad_ma) == []
    assert engine.dynamic.drops.get("invalid-packet", 0) == invalid_before + 1

    # Disconnect omitting both attr 55 and attr 80 works in default mode.
    minimal_disc = request_opts(code=40, identifier=16, timestamp=None, ma=False)
    res_disc = await send(engine, protocol, minimal_disc)
    assert len(res_disc) == 1 and res_disc[0][0] == 41
    assert not engine.state.radius_sessions

    # Restore session for strict-mode checks.
    engine.state.radius_sessions[(pid, MAC)] = AccessSession(
        "session-two", pid, MAC, "mab", Authorization(1, "port-default"),
        nas_identity=NasIdentity(b"Switch Lab"), user_name=b"user",
    )

    # 4. Strict require_event_timestamp rejects packets omitting attr 55, accepts packets with valid attr 55.
    await engine.execute("dynamic-settings", {"require_event_timestamp": True})
    inv = engine.dynamic.drops.get("invalid-packet", 0)
    assert await send(engine, protocol, request_opts(vlan(), code=43, identifier=17, timestamp=None, ma=True)) == []
    assert engine.dynamic.drops.get("invalid-packet", 0) == inv + 1
    ok_ts = await send(engine, protocol, request_opts(vlan(), code=43, identifier=18, timestamp=1301, ma=False))
    assert len(ok_ts) == 1 and ok_ts[0][0] == 44

    # 5. Strict require_message_authenticator rejects packets omitting attr 80, accepts packets with both.
    await engine.execute("dynamic-settings", {"require_message_authenticator": True})
    inv = engine.dynamic.drops.get("invalid-packet", 0)
    assert await send(engine, protocol, request_opts(code=40, identifier=19, timestamp=1301, ma=False)) == []
    assert engine.dynamic.drops.get("invalid-packet", 0) == inv + 1
    ok_strict = await send(engine, protocol, request_opts(code=40, identifier=20, timestamp=1301, ma=True))
    assert len(ok_strict) == 1 and ok_strict[0][0] == 41
    assert not engine.state.radius_sessions


@pytest.mark.asyncio
async def test_dynamic_strict_toggles_persist_and_copy_settings(store):
    from switchlab.models import copy_radius_settings
    engine, protocol, pid, sender, wall, elapsed = configured_engine(store)
    await engine.execute("dynamic-settings", {
        "require_event_timestamp": True,
        "require_message_authenticator": True,
    })
    snap = engine.snapshot()
    dyn = snap["radius"]["dynamic_authorization"]
    assert dyn["require_event_timestamp"] is True
    assert dyn["require_message_authenticator"] is True

    # Copy settings to another switch config preserves both strict toggles.
    other = initial_configuration(1)
    copied = copy_radius_settings(engine.state.cfg, other)
    assert copied.dynamic_authorization.require_event_timestamp is True
    assert copied.dynamic_authorization.require_message_authenticator is True

    # Persist via save-startup + reload.
    await engine.execute("save-startup")
    reloaded = Engine(store.load(), store)
    assert reloaded.state.cfg.radius.dynamic_authorization.require_event_timestamp is True
    assert reloaded.state.cfg.radius.dynamic_authorization.require_message_authenticator is True
