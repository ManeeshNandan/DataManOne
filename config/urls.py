from django.contrib import admin
from django.urls import path, include
from django.contrib.auth import views as auth
urlpatterns = [path('admin/', admin.site.urls),path('accounts/login/',auth.LoginView.as_view(),name='login'),path('accounts/logout/',auth.LogoutView.as_view(),name='logout'),path('',include('dam.urls'))]
from governance.auth import mfa
urlpatterns += [path('accounts/mfa/',mfa,name='local_mfa')]
from governance.ops import ready,metrics
urlpatterns += [path('health/ready/',ready),path('health/metrics/',metrics)]
from governance import identity
urlpatterns += [path('accounts/oidc/start/',identity.oidc_start,name='oidc_start'),path('accounts/oidc/callback/',identity.oidc_callback,name='oidc_callback'),path('accounts/saml/start/',identity.saml_start,name='saml_start'),path('accounts/saml/acs/',identity.saml_callback,name='saml_callback')]
