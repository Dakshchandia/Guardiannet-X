.PHONY: up down build logs reset shell-backend shell-frontend ps clean

up:
	docker-compose up --build -d
	@echo "\n✅  GuardianNet X is up"
	@echo "   Dashboard : http://localhost:5173"
	@echo "   API Docs  : http://localhost:8000/docs"
	@echo "   Neo4j     : http://localhost:7474"
	@echo "   Target Web: http://localhost:18080"

down:
	docker-compose down

build:
	docker-compose build --no-cache

logs:
	docker-compose logs -f backend frontend

reset:
	curl -s -X POST http://localhost:8000/api/v1/lab/reset | python3 -m json.tool

shell-backend:
	docker exec -it guardiannet-backend bash

shell-frontend:
	docker exec -it guardiannet-frontend sh

ps:
	docker-compose ps

clean:
	docker-compose down -v --remove-orphans
	docker image prune -f
