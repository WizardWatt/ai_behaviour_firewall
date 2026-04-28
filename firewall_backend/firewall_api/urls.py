"""URL patterns for the firewall_api app."""

from django.urls import path
from .views import AnalyzeView, HistoryView, HistoryDetailView, StatusView, ClearHistoryView

urlpatterns = [
    path('analyze/',          AnalyzeView.as_view(),        name='analyze'),
    path('history/',          HistoryView.as_view(),         name='history'),
    path('history/clear/',    ClearHistoryView.as_view(),    name='history-clear'),
    path('history/<int:pk>/', HistoryDetailView.as_view(),   name='history-detail'),
    path('status/',           StatusView.as_view(),          name='status'),
]
