# Runtime image only: CI builds the jar, so no build tools or sources ship in the image.
FROM eclipse-temurin:21-jre-alpine

RUN addgroup -S paybridge && adduser -S -G paybridge -H -s /sbin/nologin paybridge
WORKDIR /app
COPY build/libs/paybridge-backend.jar app.jar

USER paybridge
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
