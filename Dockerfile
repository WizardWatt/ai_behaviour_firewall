FROM python:3.11-slim

WORKDIR /app

COPY firewall_backend/requirements.txt firewall_backend/requirements.txt
RUN pip install --no-cache-dir -r firewall_backend/requirements.txt

COPY modules/ modules/
COPY firewall_backend/ firewall_backend/

WORKDIR /app/firewall_backend
EXPOSE 8000
CMD ["sh", "-c", "python manage.py migrate && python manage.py runserver 0.0.0.0:8000"]