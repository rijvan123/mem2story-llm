# Upload commands for mem2story-llm (run on your own computer)

GitHub asks for a personal access token, not your password.

```
# one-time Git identity
git config --global user.name "Rijvan Beg"
git config --global user.email "rijvan.beg@gmail.com"

# 1. On github.com (account rijvan123), create an EMPTY public repository named mem2story-llm (no README, no licence).
# 2. Unzip this package, then run these commands inside the folder:
cd mem2story-llm
git init -b main
git add .
git commit -m "Code release accompanying the Scientific Reports manuscript"
git remote add origin https://github.com/rijvan123/mem2story-llm.git
git push -u origin main
git tag -a v1.0.0 -m "Release v1.0.0" && git push origin v1.0.0

# Alternative with the GitHub CLI
gh repo create rijvan123/mem2story-llm --public --source=. --push
gh release create v1.0.0 --title "v1.0.0" --notes "Code release accompanying the manuscript"
```

## DOI, Route A (recommended): reserve the DOI before you upload

1. Go to zenodo.org and log in with GitHub (rijvan123).
2. Choose New upload.
3. Under "Digital Object Identifier", choose "Get a DOI now!" to reserve one.
4. Copy the DOI (10.5281/zenodo.<number>) and send it to me. I will run `scripts/update_doi.py` and send back the updated package and manuscript.
5. Upload the updated .zip to the same Zenodo draft, fill in the form from `.zenodo.json`, then Publish. After that, push to GitHub.

## DOI, Route B: let Zenodo mint the DOI from a GitHub release

1. On zenodo.org, open Account → GitHub and switch mem2story-llm ON.
2. Push the code to GitHub.
3. Release v1.0.0. Zenodo mints a DOI within a few minutes.
4. Send me the DOI. I will run `update_doi.py`.
5. Push the updated files and release v1.0.1:

```
git add . && git commit -m "Add Zenodo DOI" && git push && gh release create v1.0.1 --title "v1.0.1" --notes "DOI added"
```
