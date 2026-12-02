"""开发入口：python run.py"""

from __future__ import annotations

import os

from app import create_app
from config import BASE_DIR, DATA_DIR, DB_PATH

app = create_app()

if __name__ == "__main__":
    print(f"数据目录 : {DATA_DIR}")
    print(f"数据库   : {DB_PATH}")
    print(f"鉴权     : {'已开启' if os.environ.get('AID_API_TOKEN') else '未配置(免鉴权,仅本地)'}")
    print(f"Demo     : http://127.0.0.1:5000/")
    app.run(host="127.0.0.1", port=int(os.environ.get("AID_PORT", 5000)), debug=False)
