FROM python:3.13-alpine
RUN apk add --no-cache tzdata
WORKDIR /app
COPY exporter.py fleet_observation.py /app/
RUN addgroup -S exporter && adduser -S -G exporter exporter
USER exporter
EXPOSE 9108
CMD ["python", "-u", "/app/exporter.py"]
