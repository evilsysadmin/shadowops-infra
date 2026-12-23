.DEFAULT_GOAL := onboard-game-help
PYTHON ?= python3

.PHONY: onboard-game onboard-game-help
onboard-game-help:
	@printf '%s\n' \
	  '  make onboard-game PROJECT=<game> MODE=plan|apply|resume|public|inspect|dns|dns-audit|scaffold|credentials' \
	  '  make onboard-game PROJECT=<game> MODE=events-status|events-enable|events-disable' \
	  '  make onboard-game PROJECT=<game> MODE=scaffold SOURCE_ACCESS=public PROFILE=locked-holding-v1 HOST_SLUG=<host>' \
	  '  See docs/game-staging-notification.md and the project plan for supported modes.'

# Command-line Make variables are inherited by the child operator.
onboard-game:
	@$(PYTHON) -B scripts/project_onboarding_operator.py
