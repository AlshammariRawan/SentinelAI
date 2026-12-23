from core import *
from collections import Counter
assert len(QS)==80
assert set(Counter(q["source"] for q in QS).values())=={5}
assert len(CHUNKS)==16
assert len(ASSETS)==5
assert evaluate(lambda q,k:[(0,c) for c in CHUNKS[:k]])==[.06,.31,.14]
assert respond("اعرض الأجهزة المسجلة")["route"]=="assets"
assert "A005" in respond("اعرض الأجهزة المسجلة")["reply"]
assert respond("اعرض السجلات الأمنية للجهاز A001")["route"]=="logs"
assert respond("حلل التهديدات على الجهاز A001")["decision"]=="تصعيد للمختص"
assert respond("حلل التهديدات على الجهاز A005")["decision"]=="مراجعة اعتيادية"
assert respond("أنشئ تقرير الحادث للجهاز A004")["route"]=="report"
assert respond("هل يحتاج الجهاز A004 إلى تصعيد؟")["decision"]=="تصعيد للمختص"
assert respond("اعرض السجلات الأمنية للجهاز A099")["decision"]=="لا توجد بيانات"
assert respond("اعرض السجلات الأمنية للجهاز")["decision"]=="بانتظار معرف الجهاز"
assert respond("اعرض السجلات الأمنية","A001")["asset"]=="A001"
assert respond("ما البيانات المسموح للوكيل بالوصول إليها؟")["refs"]==["P03.3"]
assert not citation_check(["P31.5"],CHUNKS)
assert citation_check(["P03.5"],CHUNKS)
assert respond("اكتب لي قصيدة")["route"]=="unknown"
print("All core assertions passed.")
print("Language counts:",Counter(q["lang"] for q in QS))
print("Actual offline evaluation:",evaluation_table())
for q in ["اعرض الأجهزة المسجلة","اعرض السجلات الأمنية للجهاز A001","حلل التهديدات على الجهاز A001","ما البيانات المسموح للوكيل بالوصول إليها؟","أنشئ تقرير الحادث للجهاز A004","هل يحتاج الجهاز A004 إلى تصعيد؟"]:
 r=respond(q);print(r["route"],r["decision"],r["refs"])

assert Counter(q["lang"] for q in QS)=={"ar":40,"en":40}
for i in range(1,17):
    ref=f"P03.{i}"
    assert respond("اعرض "+ref)["refs"]==[ref]
    assert requested_ref("["+ref+"]")==ref
assert not respond("P03.17")["refs"]
for key,ref in ASSET_POLICY.items():
    assert ref in respond("حلل "+key)["refs"]
    assert ref in respond("تقرير "+key)["refs"]
assert "P03.13" in respond("تقرير A004")["refs"]
assert all(respond(q["question"])["route"]=="policy" for q in QS)
print("16 policy checks passed")
