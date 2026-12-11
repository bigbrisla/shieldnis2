.PHONY: up down logs test lint migrate seed

up:            ## Avvia lo stack completo
	docker compose up --build -d

down:
	docker compose down

logs:
	docker compose logs -f backend worker

test:          ## Test backend (richiede db e redis attivi)
	docker compose run --rm backend pytest -q -p no:cacheprovider

lint:
	docker compose run --rm --no-deps -u root -v "$(PWD)/backend:/app" backend sh -c "ruff check app tests --no-cache && mypy app --no-incremental; rm -rf .mypy_cache"

migrate:
	docker compose exec backend alembic upgrade head

seed:
	docker compose exec backend python -m app.seed
