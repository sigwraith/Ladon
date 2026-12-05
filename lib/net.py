"""
net.py - HTTPS for every Ladon download, with certificate checks that work on
real Windows machines. Verification is never switched off.

Trust is built from, in order:
  1. truststore (if it loads): Windows' own verification, exactly like Edge/Chrome.
     Handles antivirus / company HTTPS inspection and roots Windows hasn't fetched yet.
  2. Otherwise the Windows certificate store PLUS the Mozilla root list from
     certifi, or the copy bundled inside pip (present on every normal Python).
"""
import importlib
import ssl
import urllib.request

_CTX = None
_BACKEND = None
SSL_HELP = (
    "Python could not verify the HTTPS certificate. Run  py tests\\nettest.py  to see who is "
    "presenting the certificate. If it names your antivirus or a company proxy, turn off its "
    "HTTPS/web scanning for Python or add its root certificate to Windows; if truststore shows as "
    "unavailable, run  py -m pip install --upgrade truststore  and try again.")


def ssl_context():
    global _CTX, _BACKEND
    if _CTX is not None:
        return _CTX
    ts_err = None
    try:
        import truststore
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        _CTX, _BACKEND = ctx, f"Windows certificate store via truststore {getattr(truststore, '__version__', '')}".strip()
        return _CTX
    except ImportError:
        ts_err = "not installed"
    except Exception as e:
        ts_err = f"{type(e).__name__}: {e}"
    ctx = ssl.create_default_context()          # on Windows this loads the system ROOT/CA stores
    extra = None
    for mod in ("certifi", "pip._vendor.certifi"):
        try:
            ctx.load_verify_locations(importlib.import_module(mod).where())
            extra = mod
            break
        except Exception:
            continue
    _CTX = ctx
    _BACKEND = "Windows store" + (f" + Mozilla roots ({extra})" if extra else " only") + \
               (f" · truststore unavailable: {ts_err}" if ts_err else "")
    return ctx


def urlopen(req, timeout=30):
    return urllib.request.urlopen(req, timeout=timeout, context=ssl_context())


def is_ssl_error(e):
    r = getattr(e, "reason", e)
    return isinstance(r, ssl.SSLCertVerificationError) or "CERTIFICATE_VERIFY_FAILED" in str(e)


def backend():
    ssl_context()
    return _BACKEND
