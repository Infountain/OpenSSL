.PHONY: test frame update messages

test: frame update messages

frame:
	@set -e; out=$$(mktemp); trap 'rm -f "$$out"' EXIT; \
	$(CC) -std=c11 -Wall -Wextra -Werror -pedantic labs/frame.c -o "$$out"; "$$out"

update:
	python3 labs/update.py

messages:
	python3 labs/messages.py
