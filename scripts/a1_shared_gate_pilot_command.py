"""One fixed, disposable actual A1 shared-lock rehearsal.

Reuse the reviewed bounded nonroot pilot transport. Only the exact public
files merged in #1396, six tests, and finite result are permitted. No caller
supplied paths, URLs, source revisions, commands, credentials or runtime.
"""
from a1_runtime_pilot_command import PILOT_COMMAND, PILOT_REVISION, PILOT_FILES

SHARED_GATE_REVISION='b0a0dc9a605399035b25ae9041352eec34cec091'
SHARED_GATE_FILES=(
    ('scripts/a1_shared_mutation_rehearsal.py',7690,'51acb9f29fceb2943611aac17add12bdb8b38f5cb92d4498d68807b17ed2b388'),
    ('tests/test_a1_shared_mutation_rehearsal.py',5346,'0dd48056a3aa77d1fb4d30345992d5fef49cf0adf0f68cc583623d959ebcc914'),
)
MARKER='SHADOWOPS_A1_SHARED_GATE_PILOT_OK'

# Fixed substitutions only, fail at import if the reviewed harness no longer
# has exactly one of each expected field. Do not fork another host runner.
SHARED_GATE_COMMAND=PILOT_COMMAND
for old,new in ((repr(PILOT_REVISION),repr(SHARED_GATE_REVISION)),
                (repr(PILOT_FILES),repr(SHARED_GATE_FILES)),
                ('shadowops-a1-pilot-','shadowops-a1-shared-proof-'),
                ('test_a1_runtime_*.py','test_a1_shared_mutation_rehearsal.py'),
                ('Ran 26 tests','Ran 6 tests'),('tests=26','tests=6'),
                ('SHADOWOPS_A1_RUNTIME_PILOT_OK',MARKER)):
    if SHARED_GATE_COMMAND.count(old)!=1:raise ValueError('reviewed-pilot-harness-changed')
    SHARED_GATE_COMMAND=SHARED_GATE_COMMAND.replace(old,new)
