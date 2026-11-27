#!/bin/sh
# Assembles the static site into _site/ (what GitHub Pages serves and the release zips).
set -eu
rm -rf _site
mkdir -p _site
cp -R index.html icon.png css js schema _site/
touch _site/.nojekyll
find _site -type f | sort
