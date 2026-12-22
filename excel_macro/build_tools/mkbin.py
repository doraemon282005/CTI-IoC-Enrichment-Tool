"""Use LibreOffice's VBA exporter to compile VBA source modules into an Excel vbaProject.bin."""
import uno, sys, time, subprocess, os, zipfile
from com.sun.star.beans import PropertyValue
from com.sun.star.script import ModuleInfo
from com.sun.star.script.ModuleType import NORMAL, DOCUMENT
def P(n,v):
    p=PropertyValue(); p.Name=n; p.Value=v; return p
std_path, out_bin = sys.argv[1], sys.argv[2]
doc_mods = sys.argv[3].split(',')
proc=subprocess.Popen(["soffice","--headless","--invisible","--norestore","-env:UserInstallation=file:///tmp/lo/prof2",'--accept=socket,host=localhost,port=2003;urp;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
ctx=None
for i in range(90):
    try:
        lc=uno.getComponentContext(); r=lc.ServiceManager.createInstanceWithContext("com.sun.star.bridge.UnoUrlResolver",lc)
        ctx=r.resolve("uno:socket,host=localhost,port=2003;urp;StarOffice.ComponentContext"); break
    except Exception: time.sleep(1)
smgr=ctx.ServiceManager
cp=smgr.createInstanceWithContext("com.sun.star.configuration.ConfigurationProvider",ctx)
ua=cp.createInstanceWithArguments("com.sun.star.configuration.ConfigurationUpdateAccess",(P("nodepath","/org.openoffice.Office.Calc/Filter/Import/VBA"),))
ua.setPropertyValue("Save",True); ua.setPropertyValue("Load",True); ua.setPropertyValue("Executable",True); ua.commitChanges()
desk=smgr.createInstanceWithContext("com.sun.star.frame.Desktop",ctx)
doc=desk.loadComponentFromURL("private:factory/scalc","_blank",0,(P("Hidden",True),))
libs=doc.BasicLibraries
libs.VBACompatibilityMode=True
libs.ProjectName="Standard"
lib=libs.getByName("Standard")
def add(name, code, typ):
    mi=ModuleInfo(); mi.ModuleType=typ
    if lib.hasByName(name): lib.removeByName(name)
    if lib.hasModuleInfo(name): lib.removeModuleInfo(name)
    lib.insertModuleInfo(name, mi)
    lib.insertByName(name, "Option VBASupport 1\n"+code)
for spec in doc_mods:
    n,_,f=spec.partition('=')
    add(n, open(f).read() if f else "", DOCUMENT)
code=open(std_path,encoding='utf-8').read()
code='\n'.join(l for l in code.replace('\r\n','\n').split('\n') if not l.startswith('Attribute VB_Name'))
add("IOCEnrichment", code, NORMAL)
print("modules:", lib.getElementNames())
tmp="/tmp/lo/_vba_tmp.xlsm"
doc.storeToURL(uno.systemPathToFileUrl(tmp),(P("FilterName","Calc MS Excel 2007 VBA XML"),))
doc.close(True)
try: desk.terminate()
except Exception: pass
try: proc.wait(timeout=30)
except Exception: proc.kill()
open(out_bin,'wb').write(zipfile.ZipFile(tmp).read('xl/vbaProject.bin'))
print("wrote", out_bin, os.path.getsize(out_bin))
