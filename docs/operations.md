# Operations

## Start the Stack

```bash
cp .env.example .env  # then set GOLEK_API_TOKEN and POSTGRES_PASSWORD
docker compose up --build
```

## Upgrading from PostgreSQL 16

The stack now runs PostgreSQL 19. Since PostgreSQL 18 the official image stores
data in a major-version-specific directory under `/var/lib/postgresql` (for 19,
`/var/lib/postgresql/19/docker`) and mounts the volume there instead of at
`/var/lib/postgresql/data`. A `postgres_data` volume created by the previous
PostgreSQL 16 image is not read by PostgreSQL 19; the new image initialises an
empty database in the same volume. Dump and restore the data when upgrading:

```bash
# On the previous PostgreSQL 16 checkout
docker compose up -d postgres
docker compose exec -T postgres pg_dump -U golek -d golekthreat > golekthreat.sql
docker compose down

# On this checkout with PostgreSQL 19
docker compose up -d postgres
docker compose exec -T postgres psql -U golek -d golekthreat < golekthreat.sql
docker compose up --build
```

## Useful Commands

```bash
docker compose ps
docker compose logs --tail=200 --no-color
docker compose logs --tail=200 --no-color api frontend
```

## Health Checks

```bash
curl http://localhost:3000/api/health
curl -H "Authorization: Bearer $GOLEK_API_TOKEN" http://localhost:3000/api/playbooks
```

## Database Access

```bash
docker compose exec postgres psql -U golek -d golekthreat
```

## Reset Local Data

This removes all local PostgreSQL data for the Compose project.

```bash
docker compose down -v
docker compose up --build
```

## Production Hardening Checklist

- Add per-user accounts and RBAC (the API uses one shared bearer token).
- Put the app behind TLS.
- Use managed PostgreSQL or persistent encrypted volumes.
- Rotate `GOLEK_API_TOKEN` and the database password.
- Configure backups and recovery testing.
- Add audit logging for playbook/session/evidence changes.
