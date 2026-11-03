FROM python:3.12-slim
WORKDIR /app
COPY app.py .
USER 1000:1000
EXPOSE 8090
CMD ["python", "-u", "app.py"]
