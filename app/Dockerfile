FROM python:3.12-alpine
RUN pip install --no-cache-dir prometheus-client==0.21.1 \
 && adduser -D -u 10001 app
WORKDIR /app
COPY app.py .
USER app
EXPOSE 8000
CMD ["python", "-u", "app.py"]
