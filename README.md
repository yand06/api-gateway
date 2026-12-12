# api-gateway

Entry point for the purchasing platform: routes requests to the backend services and enforces JWT authentication.

## Stack

- Java 21
- Spring Boot 3.5.16
- Spring Cloud Gateway (WebFlux)
- Port 8080

## Routes

| Path | Target |
|---|---|
| `/api/v1/auth/**` | `http://localhost:8081` |
| `/api/v1/vendor/**` | `http://localhost:8082` |
| `/api/v1/purchasing/**` | `http://localhost:8083` |
| `/v3/api-docs/auth` | `http://localhost:8081` |
| `/v3/api-docs/vendor` | `http://localhost:8082` |
| `/v3/api-docs/purchasing` | `http://localhost:8083` |
| `/v3/api-docs/notification` | `http://localhost:8084` |
| `/v3/api-docs/logger` | `http://localhost:8086` |

## Security

- `JWTAuthFilter` validates the JWT on incoming requests.
- `BlacklistCheckFilter` rejects tokens listed in the Redis blacklist.

## Run

```powershell
.\mvnw.cmd spring-boot:run
```

Build:

```powershell
.\mvnw.cmd clean package
```

## Configuration

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | yes | JWT signing secret |
| `SWAGGER_ENABLED` | no | Enables the OpenAPI/Swagger endpoints |

## Dependencies

This service depends on `purchasing-common` 1.0.0, resolved from the [JitPack](https://jitpack.io) repository. For offline development, install the common artifact in the local Maven repository first:

```powershell
mvn install
```

from the `purchasing-common` project.
