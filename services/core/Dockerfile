FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY app.py /app/app.py
# المستخدم يتحدد وقت التشغيل من compose (user: UID:GID) فما نحتاج root
CMD ["python", "/app/app.py"]
