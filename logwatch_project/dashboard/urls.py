from django.urls import path
from . import views

urlpatterns=[

    path('', views.search_page, name='search_page'),
    path('intelligence/', views.intelligence_dashboard, name='intelligence_dashboard'),
]

