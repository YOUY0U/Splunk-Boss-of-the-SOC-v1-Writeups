@echo off
start "" http://localhost:8000/preview/repository-preview.html
py -m http.server 8000
