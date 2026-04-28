"""URL patterns for the firewall project."""

from django.urls import path, include

urlpatterns = [
    path('api/', include('firewall_api.urls')),
]
