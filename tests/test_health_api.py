import json, socket, sqlite3, tempfile, threading, unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import health_api

class HealthApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory(); cls.root=Path(cls.tmp.name); cls.db=cls.root/"health.sqlite"
        with sqlite3.connect(cls.db) as c:
            for table in sorted(health_api.REQUIRED_TABLES): c.execute(f"CREATE TABLE {table}(id INTEGER)")
        cls.stream=socket.socket(); cls.stream.bind(("127.0.0.1",0)); cls.stream.listen()
        cls.stream_port=cls.stream.getsockname()[1]
    @classmethod
    def tearDownClass(cls): cls.stream.close(); cls.tmp.cleanup()
    def setUp(self):
        self.server=health_api.create_server(str(self.db),"127.0.0.1",0,"test-token",self.stream_port)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True); self.thread.start()
        self.base=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)
    def request(self,path,token=True,method="GET"):
        headers={"Authorization":"Bearer test-token"} if token else {}
        req=Request(self.base+path,headers=headers,method=method)
        try:
            with urlopen(req,timeout=2) as r: return r.status,r.headers, r.read()
        except HTTPError as e: return e.code,e.headers,e.read()
    def test_auth_live_and_no_store(self):
        status,headers,body=self.request("/health/live",token=False)
        self.assertEqual(status,401); self.assertNotIn(b"test-token",body)
        status,headers,body=self.request("/health/live")
        self.assertEqual(status,200); self.assertEqual(json.loads(body),{"status":"live"})
        self.assertEqual(headers.get("Cache-Control"),"no-store")
    def test_ready_and_db_failure_generic(self):
        self.assertTrue(health_api.readiness(self.db,self.stream_port))
        status,_,body=self.request("/health/ready")
        self.assertEqual(status,200); self.assertEqual(json.loads(body),{"status":"ready"})
        self.assertNotIn(str(self.db).encode(),body)
        status,_,body=self.request("/health/ready?secret=x")
        self.assertEqual(status,404); self.assertNotIn(b"secret",body)
        self.server.database_path=str(self.root/"missing.sqlite")
        status,_,body=self.request("/health/ready")
        self.assertEqual(status,503); self.assertEqual(json.loads(body),{"status":"unready"})
    def test_missing_tables_or_tcp_unready(self):
        broken=self.root/"broken.sqlite"
        with sqlite3.connect(broken) as c: c.execute("CREATE TABLE users(id INTEGER)")
        self.assertFalse(health_api.readiness(broken,self.stream_port))
        self.assertFalse(health_api.readiness(self.db,1))
    def test_method_and_bind_policy(self):
        status,_,body=self.request("/health/live",method="POST")
        self.assertEqual(status,405); self.assertEqual(json.loads(body),{"status":"error"})
        with self.assertRaises(ValueError): health_api.create_server(str(self.db),"0.0.0.0",0,"",self.stream_port)
        s=health_api.create_server(str(self.db),"0.0.0.0",0,"secret",self.stream_port); s.server_close()
    def test_reject_query_and_unknown_path(self):
        for path in ("/health/live?x=1","/other"):
            status,_,body=self.request(path)
            self.assertEqual(status,404); self.assertEqual(json.loads(body),{"status":"error"})

if __name__ == "__main__": unittest.main()
