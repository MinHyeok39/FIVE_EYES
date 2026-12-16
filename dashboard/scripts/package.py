"""Create a distributable source + built UI archive, excluding secrets and local runtimes."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

root=Path(__file__).resolve().parents[1]
excluded={'.venv','node_modules','__pycache__','.pytest_cache','.git'}
target=root.parent/'five-eyes.zip'
with ZipFile(target,'w',ZIP_DEFLATED) as archive:
    for path in sorted(root.rglob('*')):
        relative=path.relative_to(root)
        if path.is_file() and not (set(relative.parts)&excluded) and path.name!='.env' and path.suffix!='.pyc':
            archive.write(path,Path(root.name)/relative)
print(target)
