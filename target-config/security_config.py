import logging
from django.dispatch import receiver
from django.contrib.auth.signals import user_login_failed, user_logged_in

log = logging.getLogger("security")

def client_ip(request):
    if request is None:
        return "unknown"
    return request.META.get("HTTP_X_FORWARDED_FOR", request.META.get("REMOTE_ADDR", "unknown")).split(",")[0].strip()

@receiver(user_login_failed)
def on_login_failed(sender, credentials, request=None, **kwargs):
    user = credentials.get("username") or credentials.get("email") or "?"
    log.warning("event=login_failed user=%s ip=%s", user, client_ip(request))

@receiver(user_logged_in)
def on_login_ok(sender, request, user, **kwargs):
    log.info("event=login_ok user=%s ip=%s", user.get_username(), client_ip(request))