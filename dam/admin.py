from django.contrib import admin
from .models import Organisation, Membership, Asset, Agent, Event, Policy, Alert, Incident, Classification, Finding, Control, AddonSetting, AuditEntry
# Django admin is restricted to superusers; tenant administrators use the portal.
admin.site.has_permission=lambda request: request.user.is_active and request.user.is_superuser
admin.site.site_header='DataManOne administration'
admin.site.register(Organisation)
admin.site.register(Membership)
@admin.register(AuditEntry)
class AuditAdmin(admin.ModelAdmin):
    list_display=('created_at','organisation','actor','action','target')
    def has_add_permission(self,request): return False
    def has_change_permission(self,request,obj=None): return False
    def has_delete_permission(self,request,obj=None): return False
