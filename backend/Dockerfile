# Runtime image only: CI builds the jar, so no build tools or sources ship in the image.
FROM eclipse-temurin:21-jre-alpine

# Pull patched OS packages at build time: base images lag behind Alpine security fixes,
# and the Trivy image gate fails on any fixable High or Critical issue (SR-21).
RUN apk upgrade --no-cache

RUN addgroup -S paybridge && adduser -S -G paybridge -H -s /sbin/nologin paybridge
WORKDIR /app
COPY build/libs/paybridge-backend.jar app.jar

USER paybridge
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
