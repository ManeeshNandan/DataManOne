"""Verified client mTLS/ACL and replicated failover in a single-host CI lab."""
import json
import os
from pathlib import Path
import sys
import socket
import ssl
import time
import uuid
from datetime import datetime, timezone

from agent.kafka_client import KafkaClient, KafkaDeliveryError
from ci.certificate_lifecycle import check_invalid_clients
from ci.tls_errors import peer_certificate_alert, local_verification_error

BOOTSTRAP = '127.0.0.1:19501,127.0.0.1:19502,127.0.0.1:19503'
TOPIC = 'dmo.ci.secure'
OTHER = 'dmo.ci.denied'
GROUP = 'dmo-ci-secure-reader'


def tls(root, identity):
    result = {'bootstrap.servers':BOOTSTRAP,'security.protocol':'SSL',
              'ssl.ca.location':str(root/'ca.pem'),'enable.ssl.certificate.verification':True,
              'ssl.endpoint.identification.algorithm':'https','broker.address.family':'v4'}
    if identity is not None:
        result.update({'ssl.certificate.location':str(root/(identity+'.pem')),
                       'ssl.key.location':str(root/(identity+'.key'))})
    return result


def wait_partition(admin, predicate):
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        try:
            part=admin.list_topics(TOPIC,timeout=3).topics[TOPIC].partitions[0]
            if part.error is None and predicate(part):
                return part
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError('Expected secure replica state not reached')


def event(index):
    return {'source_id':str(uuid.uuid5(uuid.NAMESPACE_OID,'dmo-secure:'+str(index))),
            'occurred_at':datetime.now(timezone.utc).isoformat(),'operation':'SELECT'}


def writer_client(root,topic=TOPIC,*,identity='writer'):
    os.environ.update(DMO_AGENT_INGRESS_TOPIC=topic,DMO_KAFKA_BROKERS=BOOTSTRAP,
                      DMO_KAFKA_CA=str(root/'ca.pem'),DMO_KAFKA_CERT=str(root/(identity+'.pem')),
                      DMO_KAFKA_KEY=str(root/(identity+'.key')),DMO_KAFKA_TOPIC='dmo.ci.outbound')
    return KafkaClient(None)


def send_on(client,index):
    if client.send('events',[event(index)])!={'accepted':1,'duplicates':0}:
        raise RuntimeError('Secure producer acknowledgement mismatch')


def send(root,index,topic=TOPIC,*,identity='writer'):
    send_on(writer_client(root,topic,identity=identity),index)


def require_topic_denial(action, denial_code):
    try:
        action()
    except KafkaDeliveryError as exc:
        if exc.codes!=(denial_code,) or exc.unconfirmed!=1 or exc.pending!=0:
            raise
    else:
        raise RuntimeError('Retired ingress principal unexpectedly published')


def verify(root,count):
    from confluent_kafka import Consumer, TopicPartition
    c=Consumer({**tls(root,'reader'),'group.id':GROUP,'enable.auto.commit':False,
                'enable.auto.offset.store':False,'auto.offset.reset':'earliest'})
    try:
        c.assign([TopicPartition(TOPIC,0,0)])
        deadline=time.monotonic()+45
        actual=[]
        while len(actual)<count and time.monotonic()<deadline:
            msg=c.poll(1)
            if msg is not None:
                if msg.error():
                    raise RuntimeError('Secure reader failed')
                actual.append((msg.offset(),json.loads(msg.value())['source_id']))
        expected=[(i,event(i)['source_id']) for i in range(count)]
        if actual!=expected or c.get_watermark_offsets(TopicPartition(TOPIC,0),timeout=10,cached=False)!=(0,count):
            raise RuntimeError('Secure replicated record mismatch')
    finally:
        c.close()


def handshake(root, port, identity='writer', ca='ca.pem', hostname='127.0.0.1'):
    context=ssl.create_default_context(cafile=str(root/ca))
    # TLS 1.2 makes missing-client-certificate failure observable during the
    # handshake itself rather than on a subsequent TLS 1.3 application read.
    # This applies only to the diagnostic probe, not the production client.
    context.maximum_version=ssl.TLSVersion.TLSv1_2
    if identity is not None:
        context.load_cert_chain(str(root/(identity+'.pem')),str(root/(identity+'.key')))
    with socket.create_connection(('127.0.0.1',port),timeout=6) as raw:
        with context.wrap_socket(raw,server_hostname=hostname) as connection:
            cert=connection.getpeercert()
            if not cert:
                raise RuntimeError('Missing verified server certificate')
            return tuple(value for rdn in cert.get('subject',()) for key,value in rdn if key=='commonName')


def expect_tls_denial(root,port,reason,*,identity='writer',ca='ca.pem'):
    baseline={'identity':identity,'ca':ca}
    if reason=='missing_client':
        options={'identity':None}
    elif reason=='wrong_ca':
        options={'ca':'other-ca.pem'}
    elif reason=='wrong_hostname':
        options={'hostname':'localhost'}
    elif reason=='foreign_client':
        options={'identity':'writer'}
    else:
        raise ValueError('Unknown TLS denial reason')
    handshake(root,port,**baseline)
    try:
        handshake(root,port,**{**baseline,**options})
    except ssl.SSLCertVerificationError as exc:
        if reason=='wrong_ca' and local_verification_error(exc,(18,19,20,21)):
            pass
        elif reason=='wrong_hostname' and local_verification_error(exc,(62,64)):
            pass
        else:
            raise
    except ssl.SSLError as exc:
        if reason not in ('missing_client','foreign_client') or not peer_certificate_alert(exc,(
                'SSLV3_ALERT_HANDSHAKE_FAILURE','TLSV13_ALERT_CERTIFICATE_REQUIRED',
                'TLSV1_ALERT_ACCESS_DENIED','SSLV3_ALERT_BAD_CERTIFICATE',
                'TLSV1_ALERT_UNKNOWN_CA','SSLV3_ALERT_CERTIFICATE_UNKNOWN')):
            raise
    else:
        raise RuntimeError('Invalid TLS client unexpectedly authenticated')
    handshake(root,port,**baseline)


def internal_tls_checks(root, nodes):
    # Each node has two internal listeners. Authenticate using a *different*
    # surviving node's certificate and confirm the peer's distinct identity.
    for node in nodes:
        identity='node'+str(next(peer for peer in nodes if peer!=node))
        for port in (19300+node,19400+node):
            if handshake(root,port,identity=identity,ca='internal-ca.pem')!=('dmo-node'+str(node),):
                raise RuntimeError('Incorrect internal peer certificate identity')
            for reason in ('missing_client','wrong_ca','wrong_hostname','foreign_client'):
                expect_tls_denial(root,port,reason,identity=identity,ca='internal-ca.pem')
    print('Verified internal broker/controller mTLS and trust separation',file=sys.stderr)


def acl_rules():
    from confluent_kafka.admin import AclBinding,ResourceType,ResourcePatternType,AclOperation,AclPermissionType
    def acl(resource,name,identity,operation):
        return AclBinding(resource,name,ResourcePatternType.LITERAL,
                          'User:CN=dmo-'+identity,'*',operation,AclPermissionType.ALLOW)
    # Kafka >= 2.8 permits non-transactional idempotence with topic WRITE
    # (KIP-679). Do not grant cluster-wide privileges.
    return [acl(ResourceType.TOPIC,TOPIC,'writer',AclOperation.WRITE),
            acl(ResourceType.TOPIC,TOPIC,'reader',AclOperation.READ),
            acl(ResourceType.GROUP,GROUP,'reader',AclOperation.READ)]


def acl_metadata_ready(root, port, identity, admin_factory, denial_code):
    # A fresh client with exactly one bootstrap address for each metadata
    # request avoids reusing an already-connected broker's cached state.
    config={**tls(root,identity),'bootstrap.servers':f'127.0.0.1:{port}'}
    permitted=admin_factory(config).list_topics(TOPIC,timeout=3).topics.get(TOPIC)
    denied=admin_factory(config).list_topics(OTHER,timeout=3).topics.get(OTHER)
    return (permitted is not None and permitted.error is None
            and 0 in permitted.partitions
            and permitted.partitions[0].error is None
            and permitted.partitions[0].leader in (1,2,3)
            and len(permitted.partitions[0].isrs)>=2
            and denied is not None and denied.error is not None
            and denied.error.code()==denial_code)


def wait_acl_visibility(root, ports, identities=('writer','reader')):
    from confluent_kafka import KafkaError, KafkaException
    from confluent_kafka.admin import AdminClient
    deadline=time.monotonic()+90
    pending={(port,identity) for port in ports for identity in identities}
    while pending and time.monotonic()<deadline:
        for port,identity in sorted(pending):
            try:
                if acl_metadata_ready(root,port,identity,AdminClient,KafkaError.TOPIC_AUTHORIZATION_FAILED):
                    pending.remove((port,identity))
            except KafkaException:
                pass
        if pending:
            time.sleep(1)
    if pending:
        raise RuntimeError('Expected topic ACL metadata visibility not reached')
    print('Allowed and denied topic metadata verified for expected client roles',file=sys.stderr)


def denied_write(root,identity,topic):
    from confluent_kafka import Producer,KafkaError
    # Use a non-idempotent negative control to isolate topic authorization.
    # The actual ingress producer remains idempotent.
    p=Producer({**tls(root,identity),'enable.idempotence':False,'acks':'all','message.timeout.ms':10000})
    errors=[]
    p.produce(topic,value=json.dumps(event(99)),callback=lambda err,msg:errors.append(err))
    if p.flush(12)!=0 or len(errors)!=1 or errors[0] is None or errors[0].code()!=KafkaError.TOPIC_AUTHORIZATION_FAILED:
        raise RuntimeError('Expected explicit topic ACL rejection')


def writer_permission(identity, *, remove=False):
    from confluent_kafka.admin import (AclBinding,AclBindingFilter,ResourceType,
        ResourcePatternType,AclOperation,AclPermissionType)
    if identity not in ('writer','writer-next'):
        raise ValueError('Unexpected writer identity')
    binding=AclBindingFilter if remove else AclBinding
    return binding(ResourceType.TOPIC,TOPIC,ResourcePatternType.LITERAL,
                   'User:CN=dmo-'+identity,'*',AclOperation.WRITE,AclPermissionType.ALLOW)


def retired_metadata_denied(root, port, admin_factory, denial_code):
    config={**tls(root,'writer'),'bootstrap.servers':f'127.0.0.1:{port}'}
    for topic in (TOPIC,OTHER):
        row=admin_factory(config).list_topics(topic,timeout=3).topics.get(topic)
        if row is None or row.error is None or row.error.code()!=denial_code:
            return False
    return True


def wait_retirement(root, ports):
    from confluent_kafka import KafkaError,KafkaException
    from confluent_kafka.admin import AdminClient
    deadline=time.monotonic()+90
    pending=set(ports)
    while pending and time.monotonic()<deadline:
        for port in sorted(pending):
            try:
                if retired_metadata_denied(root,port,AdminClient,KafkaError.TOPIC_AUTHORIZATION_FAILED):
                    pending.remove(port)
            except KafkaException:
                pass
        if pending:
            time.sleep(1)
    if pending:
        raise RuntimeError('Retired writer ACL still visible or denial unconfirmed')


def rotate_writer(root,admin):
    # The new certificate has a distinct principal, not merely a renewed
    # serial with the old principal. Keep the old ACL until the new path works.
    ports=(19501,19502,19503)
    for port in ports:
        handshake(root,port,identity='writer-next')
    new=writer_permission('writer-next')
    admin.create_acls([new])[new].result(30)
    wait_acl_visibility(root,ports,('writer','writer-next','reader'))
    send(root,3,identity='writer-next')
    verify(root,4)
    # Keep the exact producer object used for a successful pre-retirement
    # write. No reconstruction, credential substitution or forced reconnect.
    active_old=writer_client(root,identity='writer')
    send_on(active_old,4)
    verify(root,5)
    old=writer_permission('writer',remove=True)
    deleted=admin.delete_acls([old])[old].result(30)
    if deleted!=[writer_permission('writer')]:
        raise RuntimeError('Unexpected retired ACL deletion result')
    wait_retirement(root,ports)
    wait_acl_visibility(root,ports,('writer-next','reader'))
    # Old certificate still authenticates; explicit topic authorization
    # failure, not loss of connectivity, establishes principal retirement.
    for port in ports:
        handshake(root,port,identity='writer')
    denied_write(root,'writer',TOPIC)
    from confluent_kafka import KafkaError
    require_topic_denial(lambda:send_on(active_old,98),KafkaError.TOPIC_AUTHORIZATION_FAILED)
    require_topic_denial(lambda:send(root,99,identity='writer'),KafkaError.TOPIC_AUTHORIZATION_FAILED)
    verify(root,5)
    denied_write(root,'writer-next',OTHER)
    denied_write(root,'reader',TOPIC)
    send(root,5,identity='writer-next')
    verify(root,6)


def prepare(root,admin):
    from confluent_kafka.admin import NewTopic
    deadline=time.monotonic()+120
    while time.monotonic()<deadline:
        try:
            if set(admin.list_topics(timeout=3).brokers)=={1,2,3}:
                break
        except Exception:
            pass
        time.sleep(1)
    else:
        raise RuntimeError('Secure broker cluster unavailable')
    for future in admin.create_topics([NewTopic(name,num_partitions=1,replication_factor=3,
               config={'min.insync.replicas':'2','unclean.leader.election.enable':'false'})
               for name in (TOPIC,OTHER)],operation_timeout=30).values():
        future.result(45)
    for future in admin.create_acls(acl_rules()).values():
        future.result(30)
    leader=wait_partition(admin,lambda p:set(p.isrs)=={1,2,3} and p.leader in (1,2,3)).leader
    wait_acl_visibility(root,(19501,19502,19503))
    # Positive controls bracket the negative checks. Explicit topic rejection,
    # rather than a generic timeout, is required for ACL evidence.
    send(root,0)
    verify(root,1)
    denied_write(root,'writer',OTHER)
    denied_write(root,'reader',TOPIC)
    try:
        send(root,99,OTHER)
    except KafkaDeliveryError as exc:
        from confluent_kafka import KafkaError
        if exc.codes != (KafkaError.TOPIC_AUTHORIZATION_FAILED,) or exc.unconfirmed != 1 or exc.pending != 0:
            raise
    else:
        raise RuntimeError('Ingress client accepted unauthorized topic')
    internal_tls_checks(root,(1,2,3))
    for port in (19501,19502,19503):
        if handshake(root,port)!=('dmo-external'+str(port-19500),):
            raise RuntimeError('Incorrect external peer certificate identity')
        for reason in ('missing_client','wrong_ca','wrong_hostname'):
            expect_tls_denial(root,port,reason)
    verify(root,1)
    (root/'leader').write_text(str(leader),encoding='ascii')
    print(leader)


def main():
    if os.getenv('GITHUB_ACTIONS')!='true' or os.getenv('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('Disposable hosted CI required')
    from confluent_kafka.admin import AdminClient
    phase,root=sys.argv[1:3]
    root=Path(root)
    admin=AdminClient(tls(root,'admin'))
    if phase=='prepare':
        prepare(root,admin)
        return
    leader=int(sys.argv[3])
    if leader not in (1,2,3) or (root/'leader').read_text(encoding='ascii')!=str(leader):
        raise RuntimeError('Unexpected secure leader')
    if phase=='failover':
        wait_partition(admin,lambda p:p.leader in ({1,2,3}-{leader}) and set(p.isrs)==({1,2,3}-{leader}))
        wait_acl_visibility(root,tuple(19500+i for i in (1,2,3) if i!=leader))
        internal_tls_checks(root,tuple(i for i in (1,2,3) if i!=leader))
        verify(root,1)
        send(root,1)
        verify(root,2)
        (root/'failover-passed').touch(exist_ok=False)
    elif phase=='recovered':
        if not (root/'failover-passed').is_file():
            raise RuntimeError('Missing secure failover evidence')
        wait_partition(admin,lambda p:set(p.isrs)=={1,2,3})
        wait_acl_visibility(root,(19501,19502,19503))
        internal_tls_checks(root,(1,2,3))
        send(root,2)
        verify(root,3)
        denied_write(root,'writer',OTHER)
        denied_write(root,'reader',TOPIC)
        verify(root,3)
        rotate_writer(root,admin)
        check_invalid_clients(root,(19501,19502,19503),handshake)
        wait_acl_visibility(root,(19501,19502,19503),('writer-next','reader'))
        verify(root,6)
        send(root,6,identity='writer-next')
        verify(root,7)
        with Path('/tmp/dmo-kafka-secure-evidence.json').open('x',encoding='utf-8') as stream:
            json.dump({'status':'passed','brokers':3,'replication_factor':3,'min_in_sync_replicas':2,
                       'client_mtls':True,'tls_negative_checks_per_broker':3,'tls_brokers_checked':3,
                       'acl_visibility_initial':True,'acl_visibility_failover':True,'acl_visibility_rejoin':True,
                       'explicit_ingress_topic_denial':True,
                       'missing_client_certificate_denied':True,'untrusted_ca_denied':True,
                       'wrong_hostname_denied':True,'foreign_topic_write_denied':True,'reader_write_denied':True,
                       'ingress_client_denial_propagated':True,'leader_loss_recovered':True,
                       'replica_rejoined':True,'ordered_records_verified':7,'inter_broker_tls_qualified':True,
                       'controller_tls_qualified':True,'internal_endpoints_checked':6,
                       'internal_negative_checks_per_endpoint':4,'distinct_node_identities':True,
                       'foreign_client_ca_rejected':True,'internal_tls_during_failover':True,
                       'internal_tls_after_rejoin':True,
                       'writer_principal_rotation':True,'replacement_write_before_retirement':True,
                       'retired_principal_acl_removed':True,'retired_principal_denied_on_all_brokers':True,
                       'retired_certificate_still_authenticates':True,'retired_ingress_write_denied':True,
                       'replacement_write_after_retirement':True,'replacement_foreign_topic_denied':True,
                       'active_old_producer_pre_retirement_write':True,'same_producer_retirement_denied':True,
                       'denied_records_absent':True,'continuous_tcp_session_qualified':False,
                       'expired_client_denied':True,'future_client_denied':True,'foreign_same_principal_denied':True,
                       'invalid_client_endpoints_checked':3,'invalid_client_cases_per_endpoint':3,
                       'valid_writer_after_invalid_clients':True,
                       'certificate_revocation_qualified':False,'ca_rotation_qualified':False,
                       'cross_host_qualified':False,'production_approved':False},stream,indent=2)
    else:
        raise ValueError('Unknown phase')


if __name__=='__main__':
    main()
