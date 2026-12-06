from django.urls import path
from . import views
from enterprise import views as enterprise_views
urlpatterns=[path('',views.dashboard,name='dashboard'),path('switch/',views.switch,name='switch'),path('addons/',views.addons,name='addons'),path('simulate/',views.simulator,name='simulator'),path('policies/defaults/',views.defaults,name='defaults'),path('api/v1/collector/<str:kind>/',views.collector,name='collector'),path('report/<str:section>/',views.report,name='report'),path('manage/<str:section>/',views.listing,name='listing'),path('manage/<str:section>/new/',views.edit,name='create'),path('manage/<str:section>/<int:pk>/',views.edit,name='edit')]

urlpatterns += [path("enterprise/export/<str:section>/<str:fmt>/",enterprise_views.export,name="enterprise_export"),path("enterprise/protection/",enterprise_views.protection,name="protection")]
urlpatterns += [path('enterprise/query/<slug:query_id>/',enterprise_views.gateway,name='gateway_query')]
from governance import views as governance_views
urlpatterns += [path('governance/access/',governance_views.access_reviews,name='access_reviews'),path('governance/access/<int:pk>/decision/',governance_views.access_decision,name='access_decision'),path('governance/snapshots/',governance_views.snapshots,name='snapshots'),path('governance/snapshots/<int:pk>/',governance_views.snapshot_detail,name='snapshot_detail'),path('governance/investigation/<int:pk>/',governance_views.investigation,name='investigation'),path('governance/revision/<int:pk>/',governance_views.revision_detail,name='revision_detail'),path('governance/health/',governance_views.health,name='health')]
urlpatterns += [path('governance/mirror/',governance_views.mirror,name='mirror'),path('governance/agent/<int:pk>/rotate/',governance_views.rotate_agent,name='rotate_agent')]
urlpatterns += [path('governance/revision/<int:pk>/restore/',governance_views.restore_revision,name='restore_revision')]

urlpatterns += [path('governance/lineage/',governance_views.lineage,name='lineage')]
urlpatterns += [path('governance/assistant/',governance_views.assistant,name='assistant')]

from operations import views as operations_views
urlpatterns += [path('operations/reports/',operations_views.reports,name='report_jobs'),path('operations/reports/<uuid:public_id>/download/',operations_views.download,name='report_download'),path('operations/schedules/<int:pk>/disable/',operations_views.disable,name='report_disable')]

from governance import v08_views
urlpatterns += [path('governance/local-ai/',v08_views.local_assistant,name='local_ai'),path('governance/models/',v08_views.models,name='model_lifecycle')]

urlpatterns += [path('governance/collectors/<uuid:public_id>/lifecycle/',governance_views.collector_lifecycle,name='collector_lifecycle')]
