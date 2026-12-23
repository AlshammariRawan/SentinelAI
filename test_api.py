from fastapi import FastAPI
from fastapi.testclient import TestClient
from app import api,DashboardMiddleware,Middleware
import core
container=FastAPI(middleware=[Middleware(DashboardMiddleware)])
@container.get("/keep")
def keep():return "pass"
with TestClient(container) as c:
    assert c.get('/keep').json()=='pass'
    for path in ('/','/soc'):
        r=c.get(path)
        assert r.status_code==200 and 'server=true;' in r.text
        assert 'روان الـِـشـمـري' in r.text
    for q,route in [('اعرض الأجهزة المسجلة','assets'),('اعرض سجلات الجهاز A002','logs'),('حلل التهديدات على الجهاز A001','risk'),('ما البيانات المسموح للوكيل بالوصول إليها؟','policy'),('أنشئ تقرير الحادث للجهاز A004','report'),('هل يحتاج الجهاز إلى تصعيد؟ A001','escalation')]:
        r=c.post('/soc-api/ask',json={'question':q,'asset':'A001'})
        assert r.status_code==200 and r.json()['route']==route, r.text
    assert c.post('/soc-api/ask',json={'question':'a'*601}).status_code==422
    assert c.post('/soc-api/evaluate').json()==core.evaluation_table()
    print('Dashboard, Python actions and evaluation passed.')
