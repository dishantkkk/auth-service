# auth-service

Part of the **SaaS CRM, Invoicing & Billing Platform** microservices backend.

Registration and login with Spring Security. Issues JWTs used by the gateway.

👉 See the full architecture, all services and how to run them in the **[platform overview](https://github.com/dishantkkk/gateway-service#readme)**.

**Tech:** Java 21 · Spring Boot 3.4 · Spring Cloud

```bash
./mvnw spring-boot:run
```

## Configuration

Set these environment variables before running:

- `DB_PASSWORD`: MySQL password
- `DB_USERNAME`: MySQL user (defaults to `root`)
- `JWT_SECRET`: signing key, at least 32 characters (must match the gateway)
