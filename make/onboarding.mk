.DEFAULT_GOAL := onboard-game-help
PYTHON ?= python3

.PHONY: onboard-game onboard-game-help
onboard-game-help:
	@printf '%s\n' \
	  '  make onboard-game PROJECT=<game> MODE=plan|apply|resume|public|inspect|dns|dns-audit|scaffold' \
	  '  make onboard-game PROJECT=<game> MODE=events-status|events-enable|events-disable' \
	  '  See docs/game-staging-notification.md and the project plan for supported modes.'

# Command-line Make variables are inherited by the child operator.
onboard-game:
	@$(PYTHON) -B scripts/project_onboarding_operator.py
