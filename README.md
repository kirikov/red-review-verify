# Red Timmy verification reference: moved

The Red Timmy verification repository is now at
**https://github.com/nearai-agent-market/red-review-verify**, and the published reference is at
**https://verify.redtimmy.ai/hashes.json**.

This repository stays so that a verifier from an older evidence bundle still finds the reference at
`https://kirikov.github.io/red-review-verify/hashes.json`. A workflow copies `hashes.json` from the new
address once a day. Take the verifier itself (`verify-bundle.py`) from the new repository.
