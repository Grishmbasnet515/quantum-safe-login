FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir . \
    && useradd --create-home app \
    && install -d -o app -m 700 /data
USER app
ENV PQLOGIN_DATA_DIR=/data
VOLUME /data
EXPOSE 8000
ENTRYPOINT ["pqlogin"]
CMD ["serve", "--host", "0.0.0.0"]
