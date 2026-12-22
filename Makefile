PYTHON ?= python

.DEFAULT_GOAL := help
.PHONY: help install run web web-http test build clean

help: ## Affiche les commandes disponibles
	@echo "PassGuard - Commandes disponibles :"
	@echo "  make install    Installe les dependances Python (requirements.txt)"
	@echo "  make run        Lance l'application de bureau (CustomTkinter)"
	@echo "  make web        Lance le serveur web local HTTP + HTTPS (acces mobile Wi-Fi)"
	@echo "  make web-http   Lance le serveur web local en HTTP uniquement"
	@echo "  make test       Execute la suite complete de 54 tests unitaires"
	@echo "  make build      Empaquette l'application en executable Windows autonome (PyInstaller)"
	@echo "  make clean      Supprime build/, dist/ et les caches Python"

install: ## Installe les dependances
	$(PYTHON) -m pip install -r requirements.txt

run: ## Lance l'interface desktop
	$(PYTHON) run.py gui

web: ## Lance le serveur web local HTTP + HTTPS
	$(PYTHON) run.py web

web-http: ## Lance le serveur web local en HTTP uniquement
	$(PYTHON) run.py web --http-only

test: ## Execute les 54 tests unitaires
	$(PYTHON) run.py test

build: ## Construit l'executable Windows portable
	$(PYTHON) scripts/build_exe.py

clean: ## Nettoie les artefacts de build et caches
	$(PYTHON) -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in [pathlib.Path('build'), pathlib.Path('dist'), *pathlib.Path('.').rglob('__pycache__')]]; [p.unlink(missing_ok=True) for p in pathlib.Path('.').glob('*.spec')]"
