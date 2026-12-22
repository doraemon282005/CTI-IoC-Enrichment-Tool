import uno, sys, time, subprocess
from com.sun.star.beans import PropertyValue
def P(n,v):
    p=PropertyValue(); p.Name=n; p.Value=v; return p
proc=subprocess.Popen(["soffice","--headless","--invisible","--norestore","-env:UserInstallation=file:///tmp/lo/prof4",'--accept=socket,host=localhost,port=2004;urp;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
for i in range(90):
    try:
        lc=uno.getComponentContext(); r=lc.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver",lc)
        ctx=r.resolve("uno:socket,host=localhost,port=2004;urp;StarOffice.ComponentContext"); break
    except Exception: time.sleep(1)
smgr=ctx.ServiceManager
cp=smgr.createInstanceWithContext("com.sun.star.configuration.ConfigurationProvider",ctx)
ua=cp.createInstanceWithArguments("com.sun.star.configuration.ConfigurationUpdateAccess",(P("nodepath","/org.openoffice.Office.Calc/Filter/Import/VBA"),))
ua.setPropertyValue("Load",True); ua.commitChanges()
desk=smgr.createInstanceWithContext("com.sun.star.frame.Desktop",ctx)
doc=desk.loadComponentFromURL(uno.systemPathToFileUrl(sys.argv[1]),"_blank",0,(P("Hidden",True),))
libs=doc.BasicLibraries
for ln in libs.getElementNames():
    lib=libs.getByName(ln)
    print(ln, sorted(lib.getElementNames()))
    if lib.hasByName("IOCEnrichment"): open('/tmp/lo/lo_read.bas','w').write(lib.getByName("IOCEnrichment"))
    if lib.hasByName("ThisWorkbook"): print(lib.getByName("ThisWorkbook")[:200])
doc.close(True)
try: desk.terminate()
except Exception: pass
proc.kill()
