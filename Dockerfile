FROM docker.io/python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi "uvicorn[standard]" python-multipart
COPY server.py .
COPY axml.py .
COPY ca.crt /app/ca.crt
ENV STORE_DATA=/data
EXPOSE 8080
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8080"]
