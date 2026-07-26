.PHONY: install install-dev test lint format build-linux build-windows clean docker-build

# Setup and Installation
install:
	pip install -e .

install-dev:
	pip install -e .[test,ssh,mikrotik,camera]
	pip install black ruff mypy pytest bandit pyinstaller

# Testing and Linting
test:
	pytest tests/

lint:
	black --check .
	ruff check .
	mypy darkbrute/

format:
	black .
	ruff check --fix .

security:
	bandit -r darkbrute/ -ll -ii

# Build Standalone Binaries
build-linux:
	pyinstaller --onefile --name darkbrute \
		--hidden-import=fastapi \
		--hidden-import=uvicorn \
		--hidden-import=prometheus_client \
		--hidden-import=paramiko \
		--hidden-import=librouteros \
		--hidden-import=onvif \
		darkbrute/cli.py

build-windows:
	# Note: This command should be run in a Windows environment or via Wine
	pyinstaller --onefile --name darkbrute.exe \
		--hidden-import=fastapi \
		--hidden-import=uvicorn \
		--hidden-import=prometheus_client \
		--hidden-import=paramiko \
		--hidden-import=librouteros \
		--hidden-import=onvif \
		darkbrute/cli.py

# Docker Operations
docker-build:
	docker build -t darkbrute:latest .

docker-run:
	docker run --rm -it -v $(PWD)/config:/app/config darkbrute:latest --help

# Clean up build artifacts
clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache
	find . -type d -name __pycache__ -exec rm -rf {} +
