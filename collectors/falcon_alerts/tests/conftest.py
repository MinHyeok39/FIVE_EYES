import sys
from pathlib import Path

# 저장소 루트를 import 경로에 넣어 어느 위치에서 실행해도 `collectors.*`를 찾게 한다.
ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
