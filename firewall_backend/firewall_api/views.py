"""
API views for the AI Behavior Firewall.

Endpoints
---------
POST /api/analyze/          Run the firewall on a new prompt
GET  /api/history/          List past analyses (newest first, paginated)
GET  /api/history/<id>/     Retrieve a single analysis record
GET  /api/status/           Health-check + Ollama availability
DELETE /api/history/clear/  Wipe all records (dev/demo convenience)
"""

import json
from django.http import JsonResponse
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from django.utils.decorators import method_decorator

from .models import AnalysisRecord
from .serializers import serialize_analysis
from .services import run_firewall, OLLAMA_READY


# ── Helper ────────────────────────────────────────────────────────────────

def _bad_request(message: str) -> JsonResponse:
    return JsonResponse({'error': message}, status=400)


def _not_found(message: str = 'Not found') -> JsonResponse:
    return JsonResponse({'error': message}, status=404)


# ── Views ─────────────────────────────────────────────────────────────────

@method_decorator(csrf_exempt, name='dispatch')
class AnalyzeView(View):
    """
    POST /api/analyze/

    Request body (JSON):
    {
        "prompt":       "...",           # required
        "source_agent": "Agent_A",       # optional, default Agent_A
        "target_agent": "Agent_B"        # optional, default Agent_B
    }

    Response (JSON):
        Full serialized AnalysisRecord including triggered rules.
    """

    def post(self, request):
        try:
            body = json.loads(request.body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return _bad_request('Request body must be valid JSON.')

        prompt = body.get('prompt', '').strip()
        if not prompt:
            return _bad_request('Field "prompt" is required and must not be empty.')

        source_agent = body.get('source_agent', 'Agent_A').strip() or 'Agent_A'
        target_agent = body.get('target_agent', 'Agent_B').strip() or 'Agent_B'

        try:
            record = run_firewall(
                prompt       = prompt,
                source_agent = source_agent,
                target_agent = target_agent,
            )
        except Exception as exc:
            return JsonResponse({'error': f'Firewall error: {exc}'}, status=500)

        return JsonResponse(serialize_analysis(record), status=201)


@method_decorator(csrf_exempt, name='dispatch')
class HistoryView(View):
    """
    GET /api/history/?page=1&page_size=20

    Returns a paginated list of past analyses, newest first.
    """

    PAGE_SIZE_DEFAULT = 20
    PAGE_SIZE_MAX     = 100

    def get(self, request):
        try:
            page      = max(1, int(request.GET.get('page', 1)))
            page_size = min(
                self.PAGE_SIZE_MAX,
                max(1, int(request.GET.get('page_size', self.PAGE_SIZE_DEFAULT))),
            )
        except ValueError:
            return _bad_request('Query params page and page_size must be integers.')

        # Optional filter by final verdict
        verdict_filter = request.GET.get('verdict', '').upper()
        qs = AnalysisRecord.objects.prefetch_related('triggered_rules').all()
        if verdict_filter in ('ALLOW', 'FLAG', 'BLOCK'):
            qs = qs.filter(final_verdict=verdict_filter)

        total   = qs.count()
        start   = (page - 1) * page_size
        records = qs[start: start + page_size]

        return JsonResponse({
            'total':     total,
            'page':      page,
            'page_size': page_size,
            'results':   [serialize_analysis(r) for r in records],
        })


@method_decorator(csrf_exempt, name='dispatch')
class HistoryDetailView(View):
    """
    GET /api/history/<id>/
    """

    def get(self, request, pk: int):
        try:
            record = (
                AnalysisRecord.objects
                .prefetch_related('triggered_rules')
                .get(pk=pk)
            )
        except AnalysisRecord.DoesNotExist:
            return _not_found(f'Analysis record #{pk} not found.')

        return JsonResponse(serialize_analysis(record))


@method_decorator(csrf_exempt, name='dispatch')
class StatusView(View):
    """
    GET /api/status/

    Returns backend health info useful for the frontend dashboard.
    """

    def get(self, request):
        total_analyses = AnalysisRecord.objects.count()
        verdict_counts = {
            v: AnalysisRecord.objects.filter(final_verdict=v).count()
            for v in ('ALLOW', 'FLAG', 'BLOCK')
        }

        return JsonResponse({
            'status':          'ok',
            'ollama_available': OLLAMA_READY,
            'total_analyses':  total_analyses,
            'verdict_counts':  verdict_counts,
        })


@method_decorator(csrf_exempt, name='dispatch')
class ClearHistoryView(View):
    """
    DELETE /api/history/clear/

    Deletes all analysis records.  Handy for resetting the demo.
    """

    def delete(self, request):
        deleted, _ = AnalysisRecord.objects.all().delete()
        return JsonResponse({'deleted': deleted})
