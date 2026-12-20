FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data PORT=8080
WORKDIR /app
COPY *.py *.html ./
RUN mkdir -p /data
VOLUME /data
EXPOSE 8080
CMD ["python", "server.py"]
