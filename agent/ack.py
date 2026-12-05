"""Only a complete, non-negative integer acknowledgement advances a checkpoint."""
def validate_ack(result,expected):
    if not isinstance(result,dict):raise RuntimeError('Invalid acknowledgement')
    accepted,duplicates=result.get('accepted'),result.get('duplicates')
    if type(accepted) is not int or type(duplicates) is not int or min(accepted,duplicates)<0 or accepted+duplicates!=expected:
        raise RuntimeError('Incomplete or invalid acknowledgement; retry retained')
    return accepted,duplicates
