"""Strict TLS diagnostic classification for disposable qualification probes."""
import ssl


def peer_certificate_alert(error, allowed):
    """Recognize only an exact structured TLS reason, never exception text."""
    if not isinstance(error,ssl.SSLError) or isinstance(error,ssl.SSLCertVerificationError):
        return False
    reason=getattr(error,'reason',None)
    return type(reason) is str and reason in allowed


def local_verification_error(error, allowed):
    """Recognize exact integer verification codes; reject missing/bool codes."""
    if not isinstance(error,ssl.SSLCertVerificationError):
        return False
    code=getattr(error,'verify_code',None)
    return type(code) is int and code in allowed
