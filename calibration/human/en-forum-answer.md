Had the exact same error last month. It's not your code, it's the cached wheel. Run `pip cache purge` and then reinstall with `--no-binary :all:` for that one package. Took me two evenings to figure out, the error message points you completely in the wrong direction.

Also check you're not mixing the conda python with the system pip. `which pip` should point inside your env.
