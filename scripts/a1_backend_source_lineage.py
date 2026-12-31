"""Read-only backend-compatible source evidence, never runtime admission.

A protected frontend commit must not invalidate an unchanged backend image.
Only the reviewed Tactical save build closure is expanded here. The other
backend remains exact-main; all mutating publishers retain their existing gate.
"""
import re

SHA=re.compile(r'[a-f0-9]{40}\Z')
TACTICAL='tactical-shadowops'
# server/Dockerfile copies server index, save API, dependency locks and these
# reviewed src modules. campaignChapters was added by #1210; optional for
# historical revisions that predate it. The entire server subtree and image/save CI
# workflows are conservative inputs; build context ignore files also matter.
INPUTS={
    'server':'tree',
    'src/operativeRoster.js':'blob',
    'src/operativeIdentity.js':'blob',
    'src/campaignChapters.js':'optional-blob',
    '.github/workflows/api.yml':'blob',
    '.github/workflows/save-image-ci.yml':'blob',
    '.github/workflows/mongo-save-ci.yml':'blob',
    '.dockerignore':'optional-blob',
    'server/Dockerfile.dockerignore':'optional-blob',
}
MAX_TREE=4096

class Blocked(ValueError):pass

def require(ok):
    if not ok:raise Blocked('backend-lineage-unverified')

def valid_sha(value):return isinstance(value,str) and SHA.fullmatch(value) is not None

def input_tree(call,repo,source):
    commit=call(f'{repo}/git/commits/{source}')
    require(isinstance(commit,dict) and commit.get('sha')==source and isinstance(commit.get('tree'),dict))
    root=commit['tree'].get('sha');require(valid_sha(root))
    cached={}
    def tree(sha):
        if sha not in cached:
            value=call(f'{repo}/git/trees/{sha}')
            require(isinstance(value,dict) and value.get('sha')==sha and value.get('truncated') is False
                    and isinstance(value.get('tree'),list) and len(value['tree'])<=MAX_TREE)
            rows={}
            for row in value['tree']:
                require(isinstance(row,dict) and isinstance(row.get('path'),str) and row['path'] not in rows
                        and '/' not in row['path'] and row['path'] not in ('','.','..'))
                rows[row['path']]=row
            cached[sha]=rows
        return cached[sha]
    result={}
    for path,kind in INPUTS.items():
        parts=path.split('/');sha=root
        for index,part in enumerate(parts):
            row=tree(sha).get(part)
            leaf=index==len(parts)-1
            if row is None:
                require(leaf and kind=='optional-blob')
                result[path]=None;break
            require(valid_sha(row.get('sha')))
            if not leaf or kind=='tree':
                require(row.get('type')=='tree' and row.get('mode')=='040000')
            else:
                require(row.get('type')=='blob' and row.get('mode') in ('100644','100755'))
            sha=row['sha']
            if leaf:result[path]=(row['mode'],sha)
    return result

def classify(project,source,current,call):
    require(project in (TACTICAL,'tactics-of-matthias') and valid_sha(source) and valid_sha(current))
    if source==current:return 'exact-main'
    # Do not silently expand the former Tactics main-only contract.
    if project!=TACTICAL:return 'source-superseded'
    repo='repos/evilsysadmin/'+TACTICAL
    proof=call(f'{repo}/compare/{source}...{current}?per_page=1')
    require(isinstance(proof,dict) and proof.get('status')=='ahead' and type(proof.get('ahead_by')) is int
            and proof['ahead_by']>0 and type(proof.get('behind_by')) is int and proof['behind_by']==0
            and isinstance(proof.get('base_commit'),dict) and proof['base_commit'].get('sha')==source
            and isinstance(proof.get('merge_base_commit'),dict) and proof['merge_base_commit'].get('sha')==source)
    return 'backend-compatible-ancestor' if input_tree(call,repo,source)==input_tree(call,repo,current) else 'backend-inputs-changed'
