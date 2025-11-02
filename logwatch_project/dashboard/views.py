from django.shortcuts import render
from .models import Credentials, Victims, SessionCookies, CookieSummary
from django.db.models import Q,Count
import json

def search_page(request):
    query = request.GET.get('query', '')
    breach_events = [] 
    if query:
        # Finding all credentitals for mathcing search termed
        matching_creds = Credentials.objects.filter(
            Q(username__icontains=query)
        )

        # Getting only unique ids from all results
        victim_ids = matching_creds.values_list('victim_id', flat=True).distinct()

        #For the victims , find credentials related to them
        for vid in victim_ids:
            victim_instance = Victims.objects.get(id=vid)

            # Fetch all data related to this specific victim
            event = {
                'victim': victim_instance,
                'credentials': Credentials.objects.filter(victim_id=vid),
                'session_cookies': SessionCookies.objects.filter(victim_id=vid),
                'cookie_summary': CookieSummary.objects.filter(victim_id=vid).first()
            }
            breach_events.append(event)

    total_victims = Victims.objects.count()
    total_credentials = Credentials.objects.count()

    context = {
        'query': query,
        'breach_events': breach_events,
        'total_victims': total_victims,
        'total_credentials': total_credentials,
    }

    return render(request, 'dashboard/search.html', context)


def intelligence_dashboard(request):
    top_domains = Credentials.objects.values('domain') \
                                     .annotate(count=Count('domain')) \
                                     .order_by('-count')[:10]

    chart_labels = [item['domain'] for item in top_domains]
    chart_data = [item['count'] for item in top_domains]

    # context = {
        
    #     'chart_labels': json.dumps(chart_labels),
    #     'chart_data': json.dumps(chart_data),
    # }

    context = {
    'chart_labels': chart_labels,
    'chart_data': chart_data,
}
    return render(request, 'dashboard/intelligence.html', context)