"""Store verified signed archive in versioned S3 Object Lock COMPLIANCE mode."""
import hashlib,base64, json
from datetime import datetime,timezone,timedelta
from .archive import verify,canonical,decode_archive

def store(client,bucket,bundle,public_key,days,scope,legal_hold=False):
    if type(days) is not int or not 1<=days<=3650 or type(scope) is not int or scope<1:raise ValueError('Invalid retention')
    digest=verify(bundle,public_key,expected_scope=str(scope));payload=canonical(bundle);decode_archive(payload)
    lock=client.get_object_lock_configuration(Bucket=bucket).get('ObjectLockConfiguration',{})
    if lock.get('ObjectLockEnabled')!='Enabled':raise ValueError('Object Lock is not enabled')
    if client.get_bucket_versioning(Bucket=bucket).get('Status')!='Enabled':raise ValueError('Versioning required')
    key=f'audit/{scope}/{digest}.json';until=datetime.now(timezone.utc)+timedelta(days=days)
    params={'Bucket':bucket,'Key':key,'Body':payload,'ContentType':'application/json','ObjectLockMode':'COMPLIANCE','ObjectLockRetainUntilDate':until,'ChecksumAlgorithm':'SHA256','ChecksumSHA256':base64.b64encode(hashlib.sha256(payload).digest()).decode()}
    if legal_hold:params['ObjectLockLegalHoldStatus']='ON'
    result=client.put_object(**params);version=result.get('VersionId')
    if not version or version=='null':raise RuntimeError('Immutable version missing')
    metadata=client.head_object(Bucket=bucket,Key=key,VersionId=version,ChecksumMode='ENABLED')
    if metadata.get('ChecksumSHA256')!=params['ChecksumSHA256'] or metadata.get('ContentLength')!=len(payload):raise RuntimeError('Stored object checksum verification failed')
    retention=client.get_object_retention(Bucket=bucket,Key=key,VersionId=version)['Retention']
    if retention.get('Mode')!='COMPLIANCE' or retention['RetainUntilDate']<until-timedelta(seconds=1):raise RuntimeError('Retention verification failed')
    if legal_hold and client.get_object_legal_hold(Bucket=bucket,Key=key,VersionId=version)['LegalHold']['Status']!='ON':raise RuntimeError('Legal hold verification failed')
    return {'key':key,'version':version,'digest':digest,'retain_until':retention['RetainUntilDate'].isoformat()}
