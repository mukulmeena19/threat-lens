FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY CMakeLists.txt /app/CMakeLists.txt
COPY include /app/include
COPY src /app/src
RUN cmake -S . -B build && cmake --build build --target threatlens_analyzer --config Release
COPY backend /app/backend
COPY ml /app/ml
ENV PYTHONPATH=/app/backend
ENV THREATLENS_ANALYZER=/app/build/threatlens_analyzer
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
