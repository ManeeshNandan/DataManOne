"""Monotonic legal-hold propagation. Never automatically releases a hold."""
import re


def hold_version(client,bucket,organisation,key,version,digest):
    if type(organisation) is not int or organisation<1 or not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest) or key!=f'audit/{organisation}/{digest}.json' or not isinstance(version,str) or not version or version=='null':
        raise ValueError('Invalid immutable object reference')
    args={'Bucket':bucket,'Key':key,'VersionId':version}
    if client.get_object_legal_hold(**args)['LegalHold']['Status']!='ON':
        client.put_object_legal_hold(**args,LegalHold={'Status':'ON'})
    if client.get_object_legal_hold(**args)['LegalHold']['Status']!='ON':
        raise RuntimeError('Remote legal hold not confirmed')
    return True


def require_not_held(client,bucket,key,version):
    if client.get_object_legal_hold(Bucket=bucket,Key=key,VersionId=version)['LegalHold']['Status']!='OFF':
        raise ValueError('Remote legal hold active or unknown')
