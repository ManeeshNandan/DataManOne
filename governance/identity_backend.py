from django.contrib.auth.backends import ModelBackend
class SessionOnlyBackend(ModelBackend):
    def authenticate(self,request,**kwargs):return None
