FROM python:3.12-slim
WORKDIR /app
COPY ml/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY ml /app/ml
ENV PYTHONPATH=/app/ml
EXPOSE 8001
CMD ["uvicorn", "threatlens_ml.service:app", "--host", "0.0.0.0", "--port", "8001"]
