Attribute VB_Name = "IOCEnrichment"
'==================================================================================================
' SOC CTI - IOC Enrichment Workbook (VBA)
'
' Sheets
'   Dashboard                KPIs, charts, top-risk IOCs, top malware / actors / countries
'   IOC Input                paste IOCs in column A (from row 6), pick the Enrichment source in B2, click Enrich IOCs
'   Block Register           paste IOCs the blocking team confirmed, add the BMC Remedy ticket, click Mark as Blocked / Unblocked
'   Blocked IOCs             permanent block register (tblBlocked) with audit history
'   Threat Actor Hunt        type an actor name, pick the source, click Hunt Threat Actor
'   Actor IOCs - Malicious   hunt output (tblActorMal)
'   Actor IOCs - Suspicious  hunt output (tblActorSus)
'   Master                   every lookup ever made (tblMaster). "Latest" = Yes marks the newest record per IOC
'   Detection Rules          Recorded Future Insikt YARA / Sigma rules (tblRules) + QRadar AQL for every Sigma rule
'   Sigma to AQL             paste / load any Sigma rule -> IBM QRadar AQL
'   AQL Field Map            Sigma field -> QRadar property, log source filters, EventID hints (editable)
'   Detection Pack           every YARA / Sigma rule ONCE + consolidated QRadar AQL; exports one file per technology
'   Run Log                  one row per enrichment run (tblRuns)
'   Config                   API keys and options
'
' Modes (never mixed)
'   Open Source      VirusTotal, AbuseIPDB, GreyNoise, Shodan InternetDB, ipwho.is, OTX, URLhaus, ThreatFox, MalwareBazaar
'   Recorded Future  RF Connect API v2 + Insikt detection rules (YARA / Sigma); hunt via Entity Match + Links API
'==================================================================================================
Option Explicit

Public Const SH_DASH As String = "Dashboard"
Public Const SH_IOC As String = "IOC Input"
Public Const SH_MASTER As String = "Master"
Public Const SH_RULES As String = "Detection Rules"
Public Const SH_RUNS As String = "Run Log"
Public Const SH_CFG As String = "Config"
Public Const SH_BLKIN As String = "Block Register"
Public Const SH_BLK As String = "Blocked IOCs"
Public Const FIRST_BLOCK_ROW As Long = 9
Public Const SH_HUNT As String = "Threat Actor Hunt"
Public Const SH_HMAL As String = "Actor IOCs - Malicious"
Public Const SH_HSUS As String = "Actor IOCs - Suspicious"
Public Const SH_SIGMA As String = "Sigma to AQL"
Public Const SH_AQLMAP As String = "AQL Field Map"
Public Const SH_PACK As String = "Detection Pack"
Public Const MODE_OSINT As String = "Open Source"
Public Const MODE_RF As String = "Recorded Future"
Public Const MODE_CELL As String = "B2"
Public Const FIRST_IOC_ROW As Long = 6

' runtime settings
Private gTimeout As Long, gProxy As String, gIgnoreSsl As Boolean
Private gRules As Collection, gRuleSeen As Object
Private gHunt As Object, gHuntStats As Object, gHuntErr As String, gHuntInfo As String, gLowRisk As Long

' JSON parser state
Private jsStr As String, jsPos As Long

'==================================================================================================
'  WORKBOOK EVENTS / NAVIGATION
'==================================================================================================
Public Sub InitWorkbook()
    On Error Resume Next
    MigrateRemedy
    MigrateAql
    EnsurePackSheet
    EnsureButtons
    Application.OnKey "^+E", "EnrichIOCs"
End Sub

Public Sub EnsureButtons()
    Dim ws As Worksheet
    Set ws = ThisWorkbook.Worksheets(SH_IOC)
    If ws.Buttons.Count < 8 Then
        On Error Resume Next
        ws.Buttons.Delete
        On Error GoTo 0
        AddBtn ws, "F2", 0, 190, "Copy Malicious (not blocked)", "CopyMaliciousNotBlocked"
        AddBtn ws, "F2", 196, 120, "Block Register", "GoBlock"
        AddBtn ws, "F1", 0, 130, "Enrich IOCs", "EnrichIOCs"
        AddBtn ws, "F1", 136, 120, "Use Open Source", "UseOpenSource"
        AddBtn ws, "F1", 262, 135, "Use Recorded Future", "UseRecordedFuture"
        AddBtn ws, "F3", 0, 130, "Clear IOC List", "ClearIOCList"
        AddBtn ws, "F3", 136, 120, "Open Dashboard", "GoDashboard"
        AddBtn ws, "F3", 262, 135, "Export Detection Pack", "ExportDetectionPack"
    End If
    Set ws = ThisWorkbook.Worksheets(SH_DASH)
    If ws.Buttons.Count < 4 Then
        On Error Resume Next
        ws.Buttons.Delete
        On Error GoTo 0
        AddBtn ws, "L1", 0, 115, "Refresh Dashboard", "RefreshDashboard"
        AddBtn ws, "L1", 121, 105, "Go to IOC Input", "GoInput"
        AddBtn ws, "L1", 232, 115, "Threat Actor Hunt", "GoHunt"
        AddBtn ws, "L1", 353, 105, "Block Register", "GoBlock"
    End If
    Set ws = ThisWorkbook.Worksheets(SH_BLKIN)
    If ws.Buttons.Count < 4 Then
        On Error Resume Next
        ws.Buttons.Delete
        On Error GoTo 0
        AddBtn ws, "F3", 0, 140, "Mark as Blocked", "MarkBlocked"
        AddBtn ws, "F3", 146, 140, "Mark as Unblocked", "MarkUnblocked"
        AddBtn ws, "F5", 0, 140, "Clear Input", "ClearBlockInput"
        AddBtn ws, "F5", 146, 140, "Open Blocked IOCs", "GoBlocked"
    End If
    Set ws = ThisWorkbook.Worksheets(SH_HUNT)
    If ws.Buttons.Count < 6 Then
        On Error Resume Next
        ws.Buttons.Delete
        On Error GoTo 0
        AddBtn ws, "F3", 0, 150, "Hunt Threat Actor", "HuntThreatActor"
        AddBtn ws, "F3", 156, 120, "Use Open Source", "UseHuntOpenSource"
        AddBtn ws, "F3", 282, 135, "Use Recorded Future", "UseHuntRecordedFuture"
        AddBtn ws, "F5", 0, 150, "Copy Malicious to IOC Input", "CopyHuntToInput"
        AddBtn ws, "F5", 156, 120, "Clear Hunt Results", "ClearHuntResults"
        AddBtn ws, "F5", 282, 135, "Open Dashboard", "GoDashboard"
    End If
    If SheetExists(SH_SIGMA) Then
        Set ws = ThisWorkbook.Worksheets(SH_SIGMA)
        If ws.Buttons.Count < 6 Then
            On Error Resume Next
            ws.Buttons.Delete
            On Error GoTo 0
            AddBtn ws, "D1", 0, 160, "Convert from Clipboard", "ConvertSigmaClipboard"
            AddBtn ws, "D1", 166, 140, "Convert Sigma File...", "ConvertSigmaFile"
            AddBtn ws, "D1", 312, 120, "Convert B5", "ConvertSigmaCell"
            AddBtn ws, "D3", 0, 160, "Copy AQL", "CopyAqlOutput"
            AddBtn ws, "D3", 166, 140, "Copy AQL (one line)", "CopyAqlOneLine"
            AddBtn ws, "D3", 312, 120, "Clear", "ClearSigma"
        End If
    End If
    Set ws = ThisWorkbook.Worksheets(SH_RULES)
    If ws.Buttons.Count < 4 And ws.ListObjects(1).Range.Row >= 3 Then   ' room above the table
        On Error Resume Next
        ws.Buttons.Delete
        On Error GoTo 0
        AddBtn ws, "C1", 0, 175, "Copy AQL of selected rule", "CopySelectedAql"
        AddBtn ws, "C1", 181, 150, "Regenerate all AQL", "RegenerateAql"
        AddBtn ws, "C1", 337, 130, "Sigma to AQL sheet", "GoSigma"
        AddBtn ws, "C1", 473, 150, "Build Detection Pack", "GoPackBuild"
    End If
    If SheetExists(SH_PACK) Then
        Set ws = ThisWorkbook.Worksheets(SH_PACK)
        If ws.Buttons.Count < 3 Then
            On Error Resume Next
            ws.Buttons.Delete
            On Error GoTo 0
            AddBtn ws, "D4", 0, 160, "Build Detection Pack", "BuildDetectionPackUI"
            AddBtn ws, "D4", 166, 160, "Export Detection Pack", "ExportDetectionPack"
            AddBtn ws, "D4", 332, 170, "Copy selected QRadar query", "CopyPackAql"
        End If
    End If
End Sub

' Upgrades workbooks built before the BMC Remedy change: renames the ticket columns and adds the
' 'All Remedy Tickets' history column (back-filled from the current ticket). Safe to run repeatedly.
Public Sub MigrateRemedy()
    Dim lo As ListObject, c As Long, lc As ListColumn, r As Long, v As Variant
    On Error Resume Next
    Set lo = ThisWorkbook.Worksheets(SH_BLK).ListObjects(1)
    If Not lo Is Nothing Then
        c = HdrIdx(lo, "Ticket / Ref")
        If c > 0 Then lo.HeaderRowRange.Cells(1, c).Value = "BMC Remedy Ticket"
        c = HdrIdx(lo, "BMC Remedy Ticket")
        If c > 0 And HdrIdx(lo, "All Remedy Tickets") = 0 Then
            Set lc = lo.ListColumns.Add(c + 1)
            lc.Name = "All Remedy Tickets"
            lc.Range.ColumnWidth = 30
            If Not lo.DataBodyRange Is Nothing Then
                For r = 1 To lo.DataBodyRange.Rows.Count
                    v = lo.DataBodyRange.Cells(r, c).Value
                    If Len(CStr(v)) > 0 Then lo.DataBodyRange.Cells(r, c + 1).Value = v
                Next r
            End If
        End If
    End If
    Set lo = Nothing
    Set lo = ThisWorkbook.Worksheets(SH_MASTER).ListObjects(1)
    If Not lo Is Nothing Then
        c = HdrIdx(lo, "Block Ticket")
        If c > 0 Then lo.HeaderRowRange.Cells(1, c).Value = "BMC Remedy Ticket"
    End If
    With ThisWorkbook.Worksheets(SH_BLKIN)
        If CStr(.Range("A3").Value) <> "BMC Remedy Ticket # (required):" Then
            .Range("A3").Value = "BMC Remedy Ticket # (required):"
            .Range("A3").Font.Color = RGB(127, 29, 29)
        End If
    End With
    On Error GoTo 0
End Sub

' 1-based column index of a table header (0 if missing) - lets the macro run on old and new layouts
Private Function HdrIdx(lo As ListObject, ByVal nm As String) As Long
    Dim c As Long
    For c = 1 To lo.ListColumns.Count
        If StrComp(CStr(lo.HeaderRowRange.Cells(1, c).Value), nm, vbTextCompare) = 0 Then HdrIdx = c: Exit Function
    Next c
End Function

Private Function TicketCol(lo As ListObject) As Long
    TicketCol = HdrIdx(lo, "BMC Remedy Ticket")
    If TicketCol = 0 Then TicketCol = HdrIdx(lo, "Ticket / Ref")
    If TicketCol = 0 Then TicketCol = HdrIdx(lo, "Block Ticket")
End Function

' BMC Remedy IDs: 2-5 letter prefix (INC, CRQ, WO, TAS, PBI, PKE, REQ...) + 5-15 digits, e.g. INC000012345678
Private Function NormRemedy(ByVal t As String) As String
    NormRemedy = UCase$(Replace(Replace(Replace(Trim$(t), " ", ""), vbTab, ""), Chr(160), ""))
End Function

Private Function IsRemedyTicket(ByVal t As String) As Boolean
    Dim re As Object
    Set re = CreateObject("VBScript.RegExp")
    re.Pattern = "^[A-Z]{2,5}[0-9]{5,15}$"
    IsRemedyTicket = re.Test(t)
End Function

' "INC1; CRQ2" + "INC3" -> "INC1; CRQ2; INC3" (no duplicates)
Private Function MergeTickets(ByVal existing As String, ByVal t As String) As String
    Dim parts As Variant, i As Long
    existing = Trim$(existing)
    If Len(t) = 0 Then MergeTickets = existing: Exit Function
    If Len(existing) = 0 Then MergeTickets = t: Exit Function
    parts = Split(existing, ";")
    For i = 0 To UBound(parts)
        If StrComp(Trim$(parts(i)), t, vbTextCompare) = 0 Then MergeTickets = existing: Exit Function
    Next i
    MergeTickets = existing & "; " & t
End Function

Private Sub AddBtn(ws As Worksheet, ByVal anchor As String, ByVal dx As Double, ByVal w As Double, ByVal cap As String, ByVal macro As String)
    Dim b As Object
    Set b = ws.Buttons.Add(ws.Range(anchor).Left + dx, ws.Range(anchor).Top + 2, w, 24)
    b.Caption = cap
    b.OnAction = macro
    b.Placement = xlFreeFloating
End Sub

Public Sub UseOpenSource()
    SetMode MODE_OSINT
End Sub

Public Sub UseRecordedFuture()
    SetMode MODE_RF
End Sub

Private Sub SetMode(ByVal m As String)
    ThisWorkbook.Worksheets(SH_IOC).Range(MODE_CELL).Value = m
    Application.StatusBar = "Enrichment source: " & m
End Sub

Public Sub GoDashboard()
    ThisWorkbook.Worksheets(SH_DASH).Activate
End Sub

Public Sub GoInput()
    ThisWorkbook.Worksheets(SH_IOC).Activate
End Sub

Public Sub GoHunt()
    ThisWorkbook.Worksheets(SH_HUNT).Activate
End Sub

Public Sub GoBlock()
    ThisWorkbook.Worksheets(SH_BLKIN).Activate
End Sub

Public Sub GoBlocked()
    ThisWorkbook.Worksheets(SH_BLK).Activate
End Sub

Public Sub ClearIOCList()
    Dim ws As Worksheet, last As Long
    Set ws = ThisWorkbook.Worksheets(SH_IOC)
    If MsgBox("Clear all IOCs and inline results on '" & SH_IOC & "'? (Master history is kept)", vbQuestion + vbYesNo) <> vbYes Then Exit Sub
    last = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    If last < FIRST_IOC_ROW Then last = FIRST_IOC_ROW
    ws.Range(ws.Cells(FIRST_IOC_ROW, 1), ws.Cells(last, 9)).ClearContents
    ws.Cells(FIRST_IOC_ROW, 1).Select
End Sub

Private Function Cfg(ByVal k As String) As String
    Dim f As Range
    Set f = ThisWorkbook.Worksheets(SH_CFG).Columns(1).Find(What:=k, LookIn:=xlValues, LookAt:=xlWhole)
    If Not f Is Nothing Then Cfg = Trim$(CStr(f.Offset(0, 1).Value))
End Function

Private Sub LoadNet()
    gTimeout = Val(Cfg("HTTP_TIMEOUT_SEC")): If gTimeout <= 0 Then gTimeout = 20
    gProxy = Cfg("PROXY")
    gIgnoreSsl = (UCase$(Cfg("IGNORE_SSL_ERRORS")) = "TRUE")
End Sub

'==================================================================================================
'  MAIN - IOC ENRICHMENT
'==================================================================================================
Public Sub EnrichIOCs()
    Dim wsI As Worksheet, wsM As Worksheet, mode As String, runId As String, started As Date, t0 As Double
    Dim lastRow As Long, r As Long, raw As String, ioc As String, typ As String, res As Object
    Dim seen As Object, latest As Object, results As Collection, n As Long, total As Long
    Dim cMal As Long, cSus As Long, cCln As Long, cNh As Long, cOth As Long
    Dim prior As Object, blkIdx As Object, seenTxt As String, blkTxt As String, a As Variant
    Dim cSeen As Long, cBlk As Long, cMalNB As Long

    Set wsI = ThisWorkbook.Worksheets(SH_IOC)
    mode = CStr(wsI.Range(MODE_CELL).Value)
    If mode <> MODE_RF Then mode = MODE_OSINT
    If mode = MODE_RF And Len(Cfg("RF_API_KEY")) = 0 Then
        MsgBox "Recorded Future mode needs RF_API_KEY on the Config sheet (or switch to Open Source).", vbExclamation
        ThisWorkbook.Worksheets(SH_CFG).Activate
        Exit Sub
    End If

    lastRow = wsI.Cells(wsI.Rows.Count, 1).End(xlUp).Row
    If lastRow < FIRST_IOC_ROW Then
        MsgBox "Paste your IOCs in column A of '" & SH_IOC & "' starting at row " & FIRST_IOC_ROW & ".", vbExclamation
        Exit Sub
    End If
    total = lastRow - FIRST_IOC_ROW + 1

    LoadNet
    Set gRules = New Collection
    Set gRuleSeen = CreateObject("Scripting.Dictionary")
    Set seen = CreateObject("Scripting.Dictionary")
    Set results = New Collection
    Set wsM = ThisWorkbook.Worksheets(SH_MASTER)
    Set latest = LatestIndex(wsM.ListObjects(1))
    Set prior = PriorIndex(wsM.ListObjects(1))                          ' was this IOC received before?
    Set blkIdx = BlockIndex(ThisWorkbook.Worksheets(SH_BLK).ListObjects(1))  ' ...and confirmed blocked?

    runId = Format(Now, "yyyymmdd-hhnnss")
    started = Now
    t0 = Timer

    Application.ScreenUpdating = False
    Application.Cursor = xlWait
    wsI.Range(wsI.Cells(FIRST_IOC_ROW, 2), wsI.Cells(lastRow, 9)).ClearContents

    For r = FIRST_IOC_ROW To lastRow
        raw = Trim$(CStr(wsI.Cells(r, 1).Value))
        n = n + 1
        If Len(raw) = 0 Then GoTo nextRow
        ioc = Refang(raw)
        typ = IocType(ioc)
        If typ <> "url" Then ioc = LCase$(ioc)
        If seen.Exists(ioc) Then
            wsI.Cells(r, 2).Value = UCase$(typ)
            wsI.Cells(r, 3).Value = "Duplicate"
            GoTo nextRow
        End If
        seen.Add ioc, True
        Application.StatusBar = "[" & mode & "] Enriching " & n & "/" & total & ": " & ioc
        DoEvents

        Set res = CreateObject("Scripting.Dictionary")
        res("Scanned At") = Now
        res("Run ID") = runId
        res("Source") = mode
        res("IOC") = ioc
        res("Type") = UCase$(typ)

        ' ---- prior check against the master record + block register
        seenTxt = "": blkTxt = ""
        If prior.Exists(ioc) Then
            a = prior(ioc)
            seenTxt = "Received " & a(0) & "x before - last " & a(1) & " " & Format(a(2), "yyyy-mm-dd")
            cSeen = cSeen + 1
        End If
        If blkIdx.Exists(ioc) Then
            a = blkIdx(ioc)
            If a(0) = "Blocked" Then
                blkTxt = "Blocked " & FmtDate(a(1)) & IIf(Len(a(2)) > 0, " (Remedy " & a(2) & ")", "")
                res("Block Status") = "Blocked": res("Blocked At") = a(1)
                res("BMC Remedy Ticket") = a(2): res("Block Ticket") = a(2)
                cBlk = cBlk + 1
            Else
                blkTxt = a(0) & " " & FmtDate(a(3))
                res("Block Status") = a(0)
            End If
        End If
        res("Seen Before") = Trim$(seenTxt & IIf(Len(seenTxt) > 0 And Len(blkTxt) > 0, " | ", "") & blkTxt)

        EnrichOne ioc, typ, mode, res

        wsI.Cells(r, 2).Value = res("Type")
        wsI.Cells(r, 3).Value = res("Verdict")
        wsI.Cells(r, 4).Value = res("Score")
        wsI.Cells(r, 5).Value = mode
        wsI.Cells(r, 6).Value = IIf(Len(seenTxt) > 0, seenTxt, "New - first time seen")
        wsI.Cells(r, 7).Value = IIf(Len(blkTxt) > 0, blkTxt, IIf(res("Verdict") = "Malicious", "NOT blocked", ""))
        wsI.Cells(r, 8).Value = SafeVal(Left$(CStr(res("Key Findings")) & IIf(Len(CStr(res("Errors"))) > 0, "  [errors: " & res("Errors") & "]", ""), 2000))
        wsI.Cells(r, 9).Value = res("Scanned At")
        If res("Verdict") = "Malicious" And res("Block Status") <> "Blocked" Then cMalNB = cMalNB + 1

        Select Case CStr(res("Verdict"))
            Case "Malicious": cMal = cMal + 1
            Case "Suspicious": cSus = cSus + 1
            Case "Clean": cCln = cCln + 1
            Case "No Hits": cNh = cNh + 1
            Case Else: cOth = cOth + 1
        End Select
        results.Add res
nextRow:
    Next r

    On Error GoTo finish
    AppendMaster wsM.ListObjects(1), results, latest
    AppendRules runId, started
    AppendTable ThisWorkbook.Worksheets(SH_RUNS).ListObjects(1), _
        Row2D(Array(runId, started, mode, results.Count, cMal, cSus, cCln, cNh, cOth, gRules.Count, Round(Timer - t0, 1)))
    RefreshDashboard

finish:
    If Err.Number <> 0 Then MsgBox "Saving results failed: " & Err.Description, vbExclamation
    On Error GoTo 0
    Application.ScreenUpdating = True
    Application.Cursor = xlDefault
    Application.StatusBar = False
    wsI.Activate
    MsgBox "Run " & runId & " complete (" & mode & ")" & vbLf & vbLf & _
           results.Count & " IOC(s) enriched in " & Format(Timer - t0, "0.0") & "s" & vbLf & _
           "Malicious: " & cMal & "   Suspicious: " & cSus & "   Clean: " & cCln & "   No Hits: " & cNh & "   Other: " & cOth & _
           IIf(mode = MODE_RF, vbLf & "Detection rules: " & gRules.Count, "") & vbLf & vbLf & _
           "Received before (in Master): " & cSeen & "   |   Already blocked: " & cBlk & vbLf & _
           "Malicious and NOT yet blocked: " & cMalNB & IIf(cMalNB > 0, "  -> use 'Copy Malicious (not blocked)'", "") & vbLf & vbLf & _
           "Results were added to the Master sheet and the Dashboard was refreshed.", vbInformation, "SOC CTI IOC Enrichment"
End Sub

Private Sub EnrichOne(ByVal ioc As String, ByVal typ As String, ByVal mode As String, res As Object)
    On Error GoTo bad
    If typ = "unknown" Then
        res("Verdict") = "Error": res("Score") = 0: res("Errors") = "Not a recognised IOC"
    ElseIf (typ = "ip" Or typ = "ipv6") And IsPrivateIp(ioc) Then
        res("Verdict") = "Not Routable": res("Score") = 0: res("Key Findings") = "Private / reserved address - no external lookups"
    ElseIf mode = MODE_RF Then
        RF_Enrich ioc, typ, res
    Else
        OSINT_Enrich ioc, typ, res
    End If
    Exit Sub
bad:
    res("Verdict") = "Error"
    res("Errors") = "Macro error: " & Err.Description
End Sub

'==================================================================================================
'  TABLE WRITERS
'==================================================================================================
' ioc -> worksheet row of the record currently flagged Latest = "Yes"
Private Function LatestIndex(lo As ListObject) As Object
    Dim d As Object, iocs As Variant, flags As Variant, i As Long, ci As Long, cl As Long, k As String
    Set d = CreateObject("Scripting.Dictionary")
    Set LatestIndex = d
    If lo.DataBodyRange Is Nothing Then Exit Function
    ci = lo.ListColumns("IOC").Index
    cl = lo.ListColumns("Latest").Index
    If lo.ListRows.Count = 1 Then
        If Len(CStr(lo.DataBodyRange.Cells(1, ci).Value)) = 0 Then Exit Function
        If lo.DataBodyRange.Cells(1, cl).Value = "Yes" Then d(CStr(lo.DataBodyRange.Cells(1, ci).Value)) = lo.DataBodyRange.Row
        Exit Function
    End If
    iocs = lo.ListColumns(ci).DataBodyRange.Value
    flags = lo.ListColumns(cl).DataBodyRange.Value
    For i = 1 To UBound(iocs, 1)
        If CStr(flags(i, 1)) = "Yes" Then
            k = CStr(iocs(i, 1))
            If Len(k) > 0 Then d(k) = lo.DataBodyRange.Row + i - 1
        End If
    Next i
End Function

' ioc -> Array(times seen, last verdict, last scanned) from every Master record
Private Function PriorIndex(lo As ListObject) As Object
    Dim d As Object, iocs As Variant, ver As Variant, dts As Variant, i As Long, k As String, a As Variant
    Set d = CreateObject("Scripting.Dictionary")
    Set PriorIndex = d
    If lo.DataBodyRange Is Nothing Then Exit Function
    iocs = ColVals(lo, "IOC"): ver = ColVals(lo, "Verdict"): dts = ColVals(lo, "Scanned At")
    For i = 1 To UBound(iocs, 1)
        k = CStr(iocs(i, 1))
        If Len(k) > 0 Then
            If d.Exists(k) Then
                a = d(k)
                a(0) = a(0) + 1: a(1) = ver(i, 1): a(2) = dts(i, 1)
                d(k) = a
            Else
                d.Add k, Array(1, ver(i, 1), dts(i, 1))
            End If
        End If
    Next i
End Function

' ioc -> Array(status, first blocked, ticket, last updated, worksheet row) from the block register
Private Function BlockIndex(lo As ListObject) As Object
    Dim d As Object, v As Variant, i As Long, k As String
    Dim cI As Long, cS As Long, cF As Long, cT As Long, cU As Long
    Set d = CreateObject("Scripting.Dictionary")
    Set BlockIndex = d
    If lo.DataBodyRange Is Nothing Then Exit Function
    cI = lo.ListColumns("IOC").Index: cS = lo.ListColumns("Status").Index: cF = lo.ListColumns("First Blocked").Index
    cT = TicketCol(lo): cU = lo.ListColumns("Last Updated").Index
    v = lo.DataBodyRange.Value
    If Not IsArray(v) Then Exit Function
    For i = 1 To UBound(v, 1)
        k = CStr(v(i, cI))
        If Len(k) > 0 Then d(k) = Array(CStr(v(i, cS)), v(i, cF), IIf(cT > 0, CStr(v(i, IIf(cT > 0, cT, 1))), ""), v(i, cU), lo.DataBodyRange.Row + i - 1)
    Next i
End Function

Private Function FmtDate(ByVal v As Variant) As String
    If IsDate(v) Then FmtDate = Format(v, "yyyy-mm-dd") Else FmtDate = Left$(CStr(v), 10)
End Function

Private Sub AppendMaster(lo As ListObject, results As Collection, latest As Object)
    Dim data() As Variant, i As Long, c As Long, nCols As Long, res As Object, h As String
    Dim startRow As Long, cLatest As Long, cScore As Long, cRank As Long
    If results.Count = 0 Then Exit Sub
    nCols = lo.ListColumns.Count
    cLatest = lo.ListColumns("Latest").Index
    cScore = lo.ListColumns("Score").Index
    cRank = 0
    On Error Resume Next
    cRank = lo.ListColumns("Rank Key").Index
    On Error GoTo 0

    ' older records of these IOCs are no longer the latest
    For i = 1 To results.Count
        h = CStr(results(i)("IOC"))
        If latest.Exists(h) Then lo.Parent.Cells(latest(h), lo.Range.Column + cLatest - 1).Value = ""
    Next i

    ReDim data(1 To results.Count, 1 To nCols)
    For i = 1 To results.Count
        Set res = results(i)
        res("Latest") = "Yes"
        For c = 1 To nCols
            h = CStr(lo.HeaderRowRange.Cells(1, c).Value)
            If res.Exists(h) Then data(i, c) = SafeVal(res(h))
        Next c
    Next i
    startRow = AppendTable(lo, data)
    If cRank > 0 Then
        lo.Parent.Cells(startRow, lo.Range.Column + cRank - 1).Resize(results.Count, 1).FormulaR1C1 = _
            "=IF(RC" & (lo.Range.Column + cLatest - 1) & "=""Yes"",N(RC" & (lo.Range.Column + cScore - 1) & ")+ROW()/10000000,"""")"
    End If
End Sub

' Writes a 2-D array below the table, grows the table, returns the first written row.
Private Function AppendTable(lo As ListObject, data As Variant) As Long
    Dim ws As Worksheet, startRow As Long, nRows As Long, nCols As Long
    Set ws = lo.Parent
    nRows = UBound(data, 1) - LBound(data, 1) + 1
    nCols = lo.ListColumns.Count
    If lo.DataBodyRange Is Nothing Then
        startRow = lo.HeaderRowRange.Row + 1
    ElseIf lo.ListRows.Count = 1 And Application.WorksheetFunction.CountA(lo.DataBodyRange) = 0 Then
        startRow = lo.DataBodyRange.Row
    ElseIf lo.ListRows.Count = 1 And Len(CStr(lo.DataBodyRange.Cells(1, 1).Value)) = 0 Then
        startRow = lo.DataBodyRange.Row
    Else
        startRow = lo.DataBodyRange.Row + lo.ListRows.Count
    End If
    ws.Cells(startRow, lo.Range.Column).Resize(nRows, nCols).Value = data
    If startRow + nRows - 1 > lo.Range.Row + lo.Range.Rows.Count - 1 Then
        lo.Resize ws.Range(lo.HeaderRowRange.Cells(1, 1), ws.Cells(startRow + nRows - 1, lo.Range.Column + nCols - 1))
    End If
    AppendTable = startRow
End Function

Private Function Row2D(v As Variant) As Variant
    Dim a() As Variant, i As Long
    ReDim a(1 To 1, 1 To UBound(v) - LBound(v) + 1)
    For i = LBound(v) To UBound(v)
        a(1, i - LBound(v) + 1) = v(i)
    Next i
    Row2D = a
End Function

Private Sub AppendRules(ByVal runId As String, ByVal started As Date)
    Dim lo As ListObject, data() As Variant, i As Long, k As Long, rw As Variant
    Dim cA As Long, cN As Long, notes As String
    If gRules.Count = 0 Then Exit Sub
    MigrateAql
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    cA = HdrIdx(lo, "QRadar AQL"): cN = HdrIdx(lo, "AQL Notes")
    ReDim data(1 To gRules.Count, 1 To lo.ListColumns.Count)
    For i = 1 To gRules.Count
        rw = gRules(i)
        ' table: Scanned At, Run ID, IOC, Rule Type, Rule Set, Rule Name, File Name, Matched On, Updated, RF Note Link, Entities, Content
        data(i, 1) = started
        data(i, 2) = runId
        For k = 0 To 9
            If k + 3 <= lo.ListColumns.Count Then data(i, k + 3) = SafeVal(rw(k))
        Next k
        If cA > 0 And UCase$(CStr(rw(1))) = "SIGMA" Then        ' Sigma -> IBM QRadar AQL
            notes = ""
            data(i, cA) = SafeVal(SigmaToAql(CStr(rw(9)), notes))
            If cN > 0 Then data(i, cN) = SafeVal(notes)
        End If
    Next i
    AppendTable lo, data
End Sub

' Make a value safe for a cell: no accidental formulas, Excel's 32,767-char limit.
Private Function SafeVal(ByVal v As Variant) As Variant
    If VarType(v) = vbString Then
        If Len(v) > 32000 Then v = Left$(v, 32000)
        If Len(v) > 0 Then
            If InStr("=+@", Left$(v, 1)) > 0 Then v = "'" & v
        End If
    End If
    SafeVal = v
End Function

'==================================================================================================
'  DASHBOARD
'==================================================================================================
' Formula-driven parts recalculate by themselves; this fills the Top Malware / Actors / Countries
' tables (which need text splitting) from the latest record of every IOC.
Public Sub RefreshDashboard()
    Dim lo As ListObject, mw As Object, ac As Object, co As Object, i As Long
    Dim vLatest As Variant, vMal As Variant, vTags As Variant, vAct As Variant, vCty As Variant
    Set mw = CreateObject("Scripting.Dictionary"): mw.CompareMode = vbTextCompare
    Set ac = CreateObject("Scripting.Dictionary"): ac.CompareMode = vbTextCompare
    Set co = CreateObject("Scripting.Dictionary"): co.CompareMode = vbTextCompare
    Set lo = ThisWorkbook.Worksheets(SH_MASTER).ListObjects(1)
    If Not lo.DataBodyRange Is Nothing Then
        If lo.ListRows.Count > 1 Or Len(CStr(lo.DataBodyRange.Cells(1, lo.ListColumns("IOC").Index).Value)) > 0 Then
            vLatest = ColVals(lo, "Latest")
            vMal = ColVals(lo, "RF Related Malware")
            vTags = ColVals(lo, "Malware / Tags")
            vAct = ColVals(lo, "RF Threat Actors")
            vCty = ColVals(lo, "Country")
            For i = 1 To UBound(vLatest, 1)
                If CStr(vLatest(i, 1)) = "Yes" Then
                    CountTokens mw, CStr(vMal(i, 1)) & "|" & CStr(vTags(i, 1))
                    CountTokens ac, CStr(vAct(i, 1))
                    If Len(CStr(vCty(i, 1))) > 0 Then co(CStr(vCty(i, 1))) = co(CStr(vCty(i, 1))) + 1
                End If
            Next i
        End If
    End If
    WriteTop "dashTopMalware", mw
    WriteTop "dashTopActors", ac
    WriteTop "dashTopCountries", co
    On Error Resume Next
    ThisWorkbook.Names("dashRefreshed").RefersToRange.Value = Now
    On Error GoTo 0
    Application.Calculate
End Sub

Private Function ColVals(lo As ListObject, ByVal col As String) As Variant
    Dim v As Variant
    v = lo.ListColumns(col).DataBodyRange.Value
    If Not IsArray(v) Then
        Dim a(1 To 1, 1 To 1) As Variant
        a(1, 1) = v
        ColVals = a
    Else
        ColVals = v
    End If
End Function

Private Sub CountTokens(d As Object, ByVal s As String)
    Dim parts() As String, p As Variant, t As String
    s = Replace(s, " | ", ","): s = Replace(s, "|", ","): s = Replace(s, ";", ",")
    parts = Split(s, ",")
    For Each p In parts
        t = Trim$(CStr(p))
        If Len(t) > 1 And LCase$(t) <> "not found" Then d(t) = d(t) + 1
    Next p
End Sub

Private Sub WriteTop(ByVal nm As String, d As Object)
    Dim rng As Range, i As Long, bestK As String, bestV As Long, used As Object, k As Variant
    On Error Resume Next
    Set rng = ThisWorkbook.Names(nm).RefersToRange
    On Error GoTo 0
    If rng Is Nothing Then Exit Sub
    rng.ClearContents
    Set used = CreateObject("Scripting.Dictionary")
    For i = 1 To rng.Rows.Count
        bestK = "": bestV = 0
        For Each k In d.Keys
            If Not used.Exists(k) And d(k) > bestV Then bestK = k: bestV = d(k)
        Next k
        If bestV = 0 Then Exit For
        used(bestK) = True
        rng.Cells(i, 1).Value = SafeVal(bestK)
        rng.Cells(i, 2).Value = bestV
    Next i
End Sub

'==================================================================================================
'  DETECTION RULES EXPORT
'==================================================================================================
' Writes every rule in tblRules to <workbook folder>\rules\<type>\<file>
Public Sub ExportRulesToFolder()
    ExportDetectionPack          ' one file per technology instead of thousands of per-IOC rule files
    Exit Sub
    Dim lo As ListObject, v As Variant, r As Long, folder As String, sub_ As String, fn As String, ext As String
    Dim n As Long, content As String, cm As String, cAql As Long, nA As Long, aq As String
    Dim cIoc As Long, cType As Long, cSet As Long, cFile As Long, cMatch As Long, cLink As Long, cContent As Long
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    If lo.DataBodyRange Is Nothing Then MsgBox "No rules yet - run a Recorded Future enrichment first.", vbInformation: Exit Sub
    cIoc = lo.ListColumns("IOC").Index: cType = lo.ListColumns("Rule Type").Index
    cSet = lo.ListColumns("Rule Set (Insikt Note)").Index: cFile = lo.ListColumns("File Name").Index
    cMatch = lo.ListColumns("Matched On").Index: cLink = lo.ListColumns("RF Note Link").Index
    cContent = lo.ListColumns("Rule Content").Index
    cAql = HdrIdx(lo, "QRadar AQL")
    v = lo.DataBodyRange.Value
    If Not IsArray(v) Then MsgBox "No rules yet - run a Recorded Future enrichment first.", vbInformation: Exit Sub
    folder = ThisWorkbook.Path
    If Len(folder) = 0 Or LCase$(Left$(folder, 4)) = "http" Then folder = Environ$("USERPROFILE") & "\Documents"
    folder = folder & "\rules"
    MakeDir folder
    For r = 1 To UBound(v, 1)
        content = CStr(v(r, cContent))
        If Len(content) > 0 Then
            Select Case UCase$(CStr(v(r, cType)))
                Case "YARA": sub_ = "yara": ext = ".yar": cm = "//"
                Case "SIGMA": sub_ = "sigma": ext = ".yml": cm = "#"
                Case "SNORT": sub_ = "snort": ext = ".rules": cm = "#"
                Case Else: sub_ = "other": ext = ".txt": cm = "#"
            End Select
            MakeDir folder & "\" & sub_
            fn = SafeName(CStr(v(r, cFile)))
            If Len(fn) = 0 Then fn = "rule_" & r
            If InStr(fn, ".") = 0 Then fn = fn & ext
            WriteUtf8 folder & "\" & sub_ & "\" & fn, _
                cm & " Source  : Recorded Future Insikt Group - " & v(r, cSet) & vbCrLf & _
                cm & " RF note : " & v(r, cLink) & vbCrLf & _
                cm & " IOC     : " & v(r, cIoc) & " (matched on " & v(r, cMatch) & ")" & vbCrLf & vbCrLf & content
            n = n + 1
            If cAql > 0 And sub_ = "sigma" Then
                aq = CStr(v(r, cAql))
                If Len(aq) > 0 Then
                    MakeDir folder & "\qradar_aql"
                    WriteUtf8 folder & "\qradar_aql\" & Replace(Replace(fn, ".yml", ""), ".yaml", "") & ".aql", _
                        "-- IBM QRadar AQL converted from Sigma rule " & fn & " (IOC " & v(r, cIoc) & ")" & vbCrLf & _
                        "-- Paste the query into Log Activity > Advanced Search (AQL). Review property names first." & vbCrLf & vbCrLf & _
                        Replace(aq, vbLf, vbCrLf) & vbCrLf & vbCrLf & "-- single line:" & vbCrLf & AqlOneLine(aq) & vbCrLf
                    nA = nA + 1
                End If
            End If
        End If
    Next r
    MsgBox n & " rule file(s)" & IIf(nA > 0, " and " & nA & " QRadar AQL file(s)", "") & " written to:" & vbLf & folder, vbInformation
End Sub

'==================================================================================================
'  OPEN SOURCE MODE
'==================================================================================================
Private Sub OSINT_Enrich(ByVal ioc As String, ByVal typ As String, res As Object)
    Dim st As Long, txt As String, j As Object, k As String, errs As String, finds As String
    Dim mal As Long, susp As Long, harm As Long, undet As Long, score As Long
    Dim verdict As Integer   ' 4 malicious, 3 suspicious, 2 clean, 0 none
    Dim isIp As Boolean, host As String, v As Variant, tags As String
    Dim vtPath As String, otxType As String

    isIp = (typ = "ip" Or typ = "ipv6")
    host = ioc
    If typ = "url" Then host = UrlHost(ioc)

    ' ---------- VirusTotal
    k = Cfg("VT_API_KEY")
    If Len(k) > 0 Then
        Select Case typ
            Case "ip", "ipv6": vtPath = "ip_addresses/" & ioc
            Case "domain": vtPath = "domains/" & ioc
            Case "url": vtPath = "urls/" & Base64Url(ioc)
            Case Else: vtPath = "files/" & ioc
        End Select
        txt = Http("GET", "https://www.virustotal.com/api/v3/" & vtPath, Array("x-apikey", k), "", st)
        If st = 200 Then
            Set j = ParseJson(txt)
            mal = Val(JS(j, "data.attributes.last_analysis_stats.malicious"))
            susp = Val(JS(j, "data.attributes.last_analysis_stats.suspicious"))
            harm = Val(JS(j, "data.attributes.last_analysis_stats.harmless"))
            undet = Val(JS(j, "data.attributes.last_analysis_stats.undetected"))
            res("VirusTotal") = mal & "/" & (mal + susp + harm + undet)
            If mal >= 3 Then
                Bump verdict, 4: finds = Cat(finds, "VT: " & mal & " engines malicious")
            ElseIf mal + susp >= 1 Then
                Bump verdict, 3: finds = Cat(finds, "VT: " & mal & " malicious / " & susp & " suspicious")
            ElseIf harm + undet > 0 Then
                Bump verdict, 2
            End If
            score = MaxL(score, MinL(100, mal * 10))
            If Len(JS(j, "data.attributes.country")) > 0 Then res("Country") = JS(j, "data.attributes.country")
            If Len(JS(j, "data.attributes.as_owner")) > 0 Then res("ASN / Org") = "AS" & JS(j, "data.attributes.asn") & " " & JS(j, "data.attributes.as_owner")
            If Len(JS(j, "data.attributes.popular_threat_classification.suggested_threat_label")) > 0 Then _
                tags = Cat(tags, JS(j, "data.attributes.popular_threat_classification.suggested_threat_label"))
        ElseIf st = 404 Then
            res("VirusTotal") = "Not found"
        Else
            errs = Cat(errs, "VT HTTP " & st)
        End If
        WaitSec Val(Cfg("VT_DELAY_SEC"))
    End If

    ' ---------- IP-only sources
    If isIp Then
        k = Cfg("ABUSEIPDB_API_KEY")
        If Len(k) > 0 Then
            txt = Http("GET", "https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" & Enc(ioc), Array("Key", k), "", st)
            If st = 200 Then
                Set j = ParseJson(txt)
                v = Val(JS(j, "data.abuseConfidenceScore"))
                res("AbuseIPDB %") = v
                If v >= 75 Then
                    Bump verdict, 4: finds = Cat(finds, "AbuseIPDB " & v & "% (" & JS(j, "data.totalReports") & " reports)")
                ElseIf v >= 25 Then
                    Bump verdict, 3: finds = Cat(finds, "AbuseIPDB " & v & "%")
                Else
                    Bump verdict, 2
                End If
                score = MaxL(score, CLng(v))
                If Len(CStr(res("Country"))) = 0 Then res("Country") = JS(j, "data.countryCode")
            Else
                errs = Cat(errs, "AbuseIPDB HTTP " & st)
            End If
        End If
        If typ = "ip" Then
            k = Cfg("GREYNOISE_API_KEY")
            txt = Http("GET", "https://api.greynoise.io/v3/community/" & ioc, IIf(Len(k) > 0, Array("key", k), Empty), "", st)
            If st = 200 Then
                Set j = ParseJson(txt)
                If LCase$(JS(j, "riot")) = "true" Then
                    res("GreyNoise") = "RIOT (benign): " & JS(j, "name"): Bump verdict, 2
                Else
                    res("GreyNoise") = JS(j, "classification") & IIf(Len(JS(j, "name")) > 0, " - " & JS(j, "name"), "")
                    If JS(j, "classification") = "malicious" Then Bump verdict, 4: finds = Cat(finds, "GreyNoise: malicious")
                    If JS(j, "classification") = "benign" Then Bump verdict, 2
                End If
            ElseIf st = 404 Then
                res("GreyNoise") = "Not observed"
            ElseIf st <> 429 Then
                errs = Cat(errs, "GreyNoise HTTP " & st)
            End If
        End If
        txt = Http("GET", "https://internetdb.shodan.io/" & ioc, Empty, "", st)
        If st = 200 Then
            Set j = ParseJson(txt)
            res("Open Ports / CVEs") = JoinColl(JObj(j, "ports"), 20) & IIf(Len(JoinColl(JObj(j, "vulns"), 5)) > 0, " | CVEs: " & JoinColl(JObj(j, "vulns"), 5), "")
            v = JoinColl(JObj(j, "tags"), 10)
            If Len(v) > 0 Then
                tags = Cat(tags, CStr(v))
                If InStr(1, v, "c2", vbTextCompare) + InStr(1, v, "malware", vbTextCompare) + InStr(1, v, "compromised", vbTextCompare) > 0 Then
                    Bump verdict, 3: finds = Cat(finds, "InternetDB tags: " & v)
                End If
            End If
        End If
        txt = Http("GET", "https://ipwho.is/" & ioc, Empty, "", st)
        If st = 200 Then
            Set j = ParseJson(txt)
            If LCase$(JS(j, "success")) = "true" Then
                res("Country") = JS(j, "country_code") & " (" & JS(j, "country") & ")"
                res("ASN / Org") = "AS" & JS(j, "connection.asn") & " " & JS(j, "connection.org")
            End If
        End If
    End If

    ' ---------- AlienVault OTX
    Select Case typ
        Case "ip": otxType = "IPv4"
        Case "ipv6": otxType = "IPv6"
        Case "domain": otxType = "domain"
        Case "url": otxType = "url"
        Case Else: otxType = "file"
    End Select
    k = Cfg("OTX_API_KEY")
    txt = Http("GET", "https://otx.alienvault.com/api/v1/indicators/" & otxType & "/" & IIf(typ = "url", Enc(ioc), ioc) & "/general", _
               IIf(Len(k) > 0, Array("X-OTX-API-KEY", k), Empty), "", st)
    If st = 200 Then
        Set j = ParseJson(txt)
        v = Val(JS(j, "pulse_info.count"))
        res("OTX Pulses") = v
        If v >= 3 Then Bump verdict, 3: finds = Cat(finds, "OTX: " & v & " pulses")
    ElseIf st <> 404 Then
        errs = Cat(errs, "OTX HTTP " & st)
    End If

    ' ---------- abuse.ch (URLhaus / ThreatFox / MalwareBazaar)
    k = Cfg("ABUSECH_AUTH_KEY")
    If Len(k) > 0 Then
        If typ = "url" Then
            txt = Http("POST", "https://urlhaus-api.abuse.ch/v1/url/", Array("Auth-Key", k, "Content-Type", "application/x-www-form-urlencoded"), "url=" & Enc(ioc), st)
        ElseIf typ = "md5" Or typ = "sha256" Then
            txt = Http("POST", "https://urlhaus-api.abuse.ch/v1/payload/", Array("Auth-Key", k, "Content-Type", "application/x-www-form-urlencoded"), typ & "_hash=" & ioc, st)
        ElseIf typ <> "sha1" And typ <> "sha512" Then
            txt = Http("POST", "https://urlhaus-api.abuse.ch/v1/host/", Array("Auth-Key", k, "Content-Type", "application/x-www-form-urlencoded"), "host=" & Enc(host), st)
        Else
            st = 0
        End If
        If st = 200 Then
            Set j = ParseJson(txt)
            If JS(j, "query_status") = "ok" Then
                If typ = "url" Then
                    res("URLhaus") = JS(j, "threat") & " (" & JS(j, "url_status") & ")"
                    If JS(j, "url_status") = "online" Then Bump verdict, 4: score = MaxL(score, 90) Else Bump verdict, 3
                ElseIf typ = "md5" Or typ = "sha256" Then
                    res("URLhaus") = "Payload: " & JS(j, "signature")
                    Bump verdict, 4: score = MaxL(score, 90)
                Else
                    res("URLhaus") = "Listed (" & JS(j, "url_count") & " URLs)"
                    Bump verdict, 3
                End If
                finds = Cat(finds, "URLhaus: " & res("URLhaus"))
            End If
        End If
        If typ = "md5" Or typ = "sha256" Then
            txt = Http("POST", "https://threatfox-api.abuse.ch/api/v1/", Array("Auth-Key", k, "Content-Type", "application/json"), _
                       "{""query"":""search_hash"",""hash"":""" & ioc & """}", st)
        Else
            txt = Http("POST", "https://threatfox-api.abuse.ch/api/v1/", Array("Auth-Key", k, "Content-Type", "application/json"), _
                       "{""query"":""search_ioc"",""search_term"":""" & JEsc(IIf(typ = "url", ioc, host)) & """}", st)
        End If
        If st = 200 Then
            Set j = ParseJson(txt)
            If JS(j, "query_status") = "ok" Then
                v = Val(JS(j, "data.0.confidence_level"))
                res("ThreatFox") = JS(j, "data.0.malware_printable") & " (" & JS(j, "data.0.threat_type") & ", conf " & v & "%)"
                If v >= 50 Then Bump verdict, 4 Else Bump verdict, 3
                score = MaxL(score, CLng(v))
                finds = Cat(finds, "ThreatFox: " & res("ThreatFox"))
                tags = Cat(tags, JS(j, "data.0.malware_printable"))
            End If
        End If
        If typ = "md5" Or typ = "sha1" Or typ = "sha256" Then
            txt = Http("POST", "https://mb-api.abuse.ch/api/v1/", Array("Auth-Key", k, "Content-Type", "application/x-www-form-urlencoded"), _
                       "query=get_info&hash=" & ioc, st)
            If st = 200 Then
                Set j = ParseJson(txt)
                If JS(j, "query_status") = "ok" Then
                    res("MalwareBazaar") = JS(j, "data.0.signature") & " | " & JS(j, "data.0.file_name") & " (" & JS(j, "data.0.file_type") & ")"
                    Bump verdict, 4: score = MaxL(score, 100)
                    finds = Cat(finds, "MalwareBazaar: known malware " & JS(j, "data.0.signature"))
                    tags = Cat(tags, JS(j, "data.0.signature"))
                ElseIf JS(j, "query_status") = "hash_not_found" Then
                    res("MalwareBazaar") = "Not found"
                End If
            End If
        End If
    End If

    res("Malware / Tags") = tags
    res("Key Findings") = finds
    res("Errors") = errs
    res("Score") = score
    res("Verdict") = VerdictName(verdict)
End Sub

'==================================================================================================
'  RECORDED FUTURE MODE
'==================================================================================================
Private Sub RF_Enrich(ByVal ioc As String, ByVal typ As String, res As Object)
    Dim key As String, base As String, ent As String, st As Long, txt As String, j As Object
    Dim score As Long, crit As Long, ev As Object, e As Variant, s As String, i As Long
    Dim rel As Object, grp As Variant, ents As Object, it As Variant, malIds As Collection, malNames As Collection
    Dim actors As String, malware As String, eid As String, top As String, evid As String, lvl As Long
    Dim before As Long, maxMal As Long, yc As Long, sc As Long, ruleErr As String, arr As Variant

    key = Cfg("RF_API_KEY")
    base = Cfg("RF_API_BASE"): If Len(base) = 0 Then base = "https://api.recordedfuture.com"
    If Right$(base, 1) = "/" Then base = Left$(base, Len(base) - 1)
    Select Case typ
        Case "ip", "ipv6": ent = "ip"
        Case "domain": ent = "domain"
        Case "url": ent = "url"
        Case Else: ent = "hash"
    End Select

    txt = Http("GET", base & "/v2/" & ent & "/" & IIf(typ = "url", Enc(ioc), ioc) & _
               "?fields=entity,risk,intelCard,timestamps,location,relatedEntities", Array("X-RFToken", key), "", st)
    If st = 404 Then
        res("Verdict") = "No Hits": res("Score") = 0: res("RF Criticality") = "Not found": res("Key Findings") = "Not found in Recorded Future"
        Exit Sub
    ElseIf st <> 200 Then
        res("Verdict") = "Error": res("Errors") = "RF HTTP " & st & IIf(st = 401 Or st = 403, " - check RF_API_KEY", "")
        Exit Sub
    End If

    Set j = ParseJson(txt)
    score = Val(JS(j, "data.risk.score"))
    crit = Val(JS(j, "data.risk.criticality"))
    res("Score") = score
    res("RF Criticality") = JS(j, "data.risk.criticalityLabel")
    res("RF Risk Rules Triggered") = JS(j, "data.risk.riskString")
    res("RF First Seen") = Left$(JS(j, "data.timestamps.firstSeen"), 10)
    res("RF Last Seen") = Left$(JS(j, "data.timestamps.lastSeen"), 10)
    res("RF Intel Card") = JS(j, "data.intelCard")
    res("Country") = JS(j, "data.location.location.country")
    res("ASN / Org") = Trim$(JS(j, "data.location.asn") & " " & JS(j, "data.location.organization"))

    ' evidence (risk rules), most critical first
    Set ev = JObj(j, "data.risk.evidenceDetails")
    If Not ev Is Nothing Then
        For lvl = 4 To 0 Step -1
            For Each e In ev
                If Val(JS(e, "criticality")) = lvl Then
                    top = Cat(top, JS(e, "rule"))
                    evid = evid & IIf(Len(evid) > 0, vbLf, "") & "[" & JS(e, "criticalityLabel") & "] " & JS(e, "rule") & ": " & Left$(JS(e, "evidenceString"), 250)
                End If
            Next e
        Next lvl
        res("RF Top Risk Rules") = top
        res("RF Evidence") = evid
    End If

    ' related malware / threat actors
    Set malIds = New Collection: Set malNames = New Collection
    Set rel = JObj(j, "data.relatedEntities")
    If Not rel Is Nothing Then
        For Each grp In rel
            Set ents = JObj(grp, "entities")
            If Not ents Is Nothing Then
                i = 0
                For Each it In ents
                    i = i + 1
                    If i > 8 Then Exit For
                    If JS(grp, "type") = "RelatedMalware" Then
                        malware = Cat(malware, JS(it, "entity.name"))
                        malIds.Add JS(it, "entity.id"): malNames.Add JS(it, "entity.name")
                    ElseIf JS(grp, "type") = "RelatedThreatActor" Then
                        actors = Cat(actors, JS(it, "entity.name"))
                    End If
                Next it
            End If
        Next grp
    End If
    res("RF Related Malware") = malware
    res("RF Threat Actors") = actors

    If score >= 65 Or crit >= 3 Then
        res("Verdict") = "Malicious"
    ElseIf score >= 25 Or crit = 2 Then
        res("Verdict") = "Suspicious"
    ElseIf score = 0 And crit = 0 Then
        res("Verdict") = "Clean"
    Else
        res("Verdict") = "No Hits"
    End If

    s = "RF risk " & score & "/99 (" & res("RF Criticality") & ")"
    If Len(CStr(res("RF Risk Rules Triggered"))) > 0 Then s = s & "; " & res("RF Risk Rules Triggered") & " risk rules"
    If Len(top) > 0 Then s = s & "; top: " & Left$(top, 300)
    If Len(malware) > 0 Then s = s & "; malware: " & malware
    If Len(actors) > 0 Then s = s & "; actors: " & actors
    res("Key Findings") = s

    ' ---------- Insikt detection rules (YARA / Sigma)
    eid = JS(j, "data.entity.id")
    If Len(eid) = 0 Then
        Select Case ent
            Case "ip": eid = "ip:" & ioc
            Case "domain": eid = "idn:" & ioc
            Case "url": eid = "url:" & ioc
            Case Else: eid = "hash:" & ioc
        End Select
    End If
    before = gRules.Count
    ruleErr = RF_Rules(base, key, ioc, eid, "IOC (direct)")
    If UCase$(Cfg("RF_RULES_RELATED")) <> "FALSE" And Len(ruleErr) = 0 Then
        maxMal = Val(Cfg("RF_RULES_MAX_MALWARE")): If maxMal <= 0 Then maxMal = 3
        For i = 1 To malIds.Count
            If i > maxMal Then Exit For
            RF_Rules base, key, ioc, malIds(i), "Related malware: " & malNames(i)
        Next i
    End If
    For i = before + 1 To gRules.Count
        arr = gRules(i)
        If arr(1) = "YARA" Then yc = yc + 1 Else sc = sc + 1
    Next i
    If yc + sc > 0 Then
        res("Detection Rules") = yc & " YARA, " & sc & " Sigma/other"
        res("Key Findings") = res("Key Findings") & "; detection rules: " & res("Detection Rules")
    End If
    If Len(ruleErr) > 0 Then res("Errors") = ruleErr
End Sub

' Searches RF detection rules for one entity. Adds rows to gRules. Returns error text (or "").
Private Function RF_Rules(ByVal base As String, ByVal key As String, ByVal ioc As String, ByVal eid As String, ByVal basis As String) As String
    Dim body As String, st As Long, txt As String, j As Object, docs As Object, d As Variant, rules As Object, rl As Variant
    Dim types As Variant, t As Variant, tl As String, uid As String, docId As String, fname As String

    types = Split(Cfg("RF_RULE_TYPES"), ",")
    For Each t In types
        If Len(Trim$(t)) > 0 Then tl = tl & IIf(Len(tl) > 0, ",", "") & """" & LCase$(Trim$(t)) & """"
    Next t
    If Len(tl) = 0 Then tl = """yara"",""sigma"""
    body = "{""filter"":{""types"":[" & tl & "],""entities"":[""" & JEsc(eid) & """]},""limit"":10}"
    txt = Http("POST", base & "/detection-rule/search", Array("X-RFToken", key, "Content-Type", "application/json"), body, st)
    If st = 401 Or st = 403 Then RF_Rules = "Detection Rule API access denied (HTTP " & st & ") - token may lack the entitlement": Exit Function
    If st <> 200 Then Exit Function          ' 400/404 = entity unknown to the rule index -> no rules

    Set j = ParseJson(txt)
    Set docs = JObj(j, "result")
    If docs Is Nothing Then Exit Function
    For Each d In docs
        docId = JS(d, "id")
        Set rules = JObj(d, "rules")
        If Not rules Is Nothing Then
            For Each rl In rules
                fname = JS(rl, "file_name"): If Len(fname) = 0 Then fname = JS(rl, "name")
                uid = ioc & "|" & docId & "|" & fname
                If Not gRuleSeen.Exists(uid) Then
                    gRuleSeen.Add uid, gRules.Count + 1
                    ' 0 IOC, 1 type, 2 title, 3 rule name, 4 file, 5 matched on, 6 updated, 7 link, 8 entities, 9 content
                    gRules.Add Array(ioc, UCase$(JS(d, "type")), JS(d, "title"), JS(rl, "name"), fname, basis, _
                                     Left$(JS(d, "updated"), 10), "https://app.recordedfuture.com/portal/analyst-note/" & docId, _
                                     EntityNames(JObj(rl, "entities")), JS(rl, "content"))
                End If
            Next rl
        End If
    Next d
End Function

Private Function EntityNames(c As Object) As String
    Dim e As Variant
    If c Is Nothing Then Exit Function
    For Each e In c
        EntityNames = Cat(EntityNames, JS(e, "name"))
    Next e
End Function

'==================================================================================================
'  THREAT ACTOR HUNT
'  Input  : 'Threat Actor Hunt' sheet  (B3 actor name(s), B4 source, B5 max IOCs per source,
'           B6 RF technical-link timeframe, B7 keep previous results, B8 optional RF entity ID)
'  Output : 'Actor IOCs - Malicious' (tblActorMal) and 'Actor IOCs - Suspicious' (tblActorSus)
'  Open Source     : AlienVault OTX pulses, ThreatFox tag, MalwareBazaar tag, URLhaus tag
'  Recorded Future : Entity Match (actor -> RF ID) + Links API (validated IOCs with RF risk score)
'==================================================================================================
Public Sub HuntThreatActor()
    Dim ws As Worksheet, actorTxt As String, mode As String, names() As String, i As Long, nm As String
    Dim huntId As String, t0 As Double, started As Date, maxPer As Long, keep As Boolean, nMal As Long, nSus As Long

    Set ws = ThisWorkbook.Worksheets(SH_HUNT)
    actorTxt = Trim$(CStr(ws.Range("B3").Value))
    If Len(actorTxt) = 0 Then
        MsgBox "Enter a threat actor name in B3 (for example APT29, Lazarus Group, FIN7). " & _
               "Separate aliases with commas.", vbExclamation
        Exit Sub
    End If
    mode = CStr(ws.Range("B4").Value)
    If mode <> MODE_RF Then mode = MODE_OSINT
    If mode = MODE_RF And Len(Cfg("RF_API_KEY")) = 0 Then
        MsgBox "Recorded Future mode needs RF_API_KEY on the Config sheet (or switch to Open Source).", vbExclamation
        Exit Sub
    End If
    maxPer = Val(ws.Range("B5").Value): If maxPer <= 0 Then maxPer = 500
    keep = (UCase$(CStr(ws.Range("B7").Value)) = "TRUE")

    LoadNet
    Set gHunt = CreateObject("Scripting.Dictionary")
    Set gHuntStats = CreateObject("Scripting.Dictionary")
    gHuntErr = "": gHuntInfo = "": gLowRisk = 0
    huntId = "H" & Format(Now, "yyyymmdd-hhnnss")
    started = Now
    t0 = Timer
    Application.ScreenUpdating = False
    Application.Cursor = xlWait

    names = Split(actorTxt, ",")
    If mode = MODE_RF Then
        Hunt_RF names, Trim$(CStr(ws.Range("B8").Value)), Trim$(CStr(ws.Range("B6").Value)), maxPer
    Else
        If Len(Cfg("ABUSECH_AUTH_KEY")) = 0 Then gHuntInfo = Cat(gHuntInfo, "ThreatFox / MalwareBazaar / URLhaus skipped - no ABUSECH_AUTH_KEY on Config")
        For i = 0 To UBound(names)
            nm = Trim$(names(i))
            If Len(nm) > 0 Then
                Application.StatusBar = "Hunting '" & nm & "' - AlienVault OTX..."
                DoEvents
                Hunt_OTX nm, maxPer
                If Len(Cfg("ABUSECH_AUTH_KEY")) > 0 Then
                    Application.StatusBar = "Hunting '" & nm & "' - abuse.ch (ThreatFox / MalwareBazaar / URLhaus)..."
                    DoEvents
                    Hunt_ThreatFox nm, maxPer
                    Hunt_MalwareBazaar nm, maxPer
                    Hunt_URLhaus nm, maxPer
                End If
            End If
        Next i
    End If

    On Error GoTo writeFail
    WriteHuntResults huntId, started, actorTxt, mode, keep, nMal, nSus
    WriteHuntSummary ws, huntId, started, actorTxt, mode, Timer - t0
writeFail:
    If Err.Number <> 0 Then MsgBox "Writing hunt results failed: " & Err.Description, vbExclamation
    On Error GoTo 0
    Application.ScreenUpdating = True
    Application.Cursor = xlDefault
    Application.StatusBar = False
    ws.Activate
    MsgBox "Threat actor hunt complete: " & actorTxt & " (" & mode & ")" & vbLf & vbLf & _
           "Malicious IOCs : " & nMal & "   -> '" & SH_HMAL & "'" & vbLf & _
           "Suspicious IOCs: " & nSus & "   -> '" & SH_HSUS & "'" & _
           IIf(gLowRisk > 0, vbLf & "(" & gLowRisk & " low-risk RF links ignored, risk < 25)", "") & _
           IIf(Len(gHuntErr) > 0, vbLf & vbLf & "Warnings: " & gHuntErr, ""), vbInformation, "Threat Actor Hunt"
End Sub

' Adds / merges one IOC into the hunt result set (a Malicious hit anywhere wins over Suspicious).
Private Sub AddHuntIOC(ByVal ioc As String, ByVal typ As String, ByVal verdict As String, ByVal score As Long, _
                       ByVal family As String, ByVal firstSeen As String, ByVal lastSeen As String, _
                       ByVal platform As String, ByVal ref As String, ByVal ctx As String)
    Dim k As String, a As Variant
    ioc = Trim$(ioc)
    If Len(ioc) = 0 Or Len(typ) = 0 Then Exit Sub
    If typ <> "URL" Then ioc = LCase$(ioc)
    k = LCase$(ioc)
    gHuntStats(platform & "|" & verdict) = gHuntStats(platform & "|" & verdict) + 1
    If Not gHunt.Exists(k) Then
        gHunt.Add k, Array(ioc, typ, verdict, score, family, firstSeen, lastSeen, platform, ref, ctx)
    Else
        a = gHunt(k)
        If verdict = "Malicious" Then a(2) = "Malicious"
        If score > a(3) Then a(3) = score
        If Len(family) > 0 And InStr(1, a(4), family, vbTextCompare) = 0 Then a(4) = Cat(CStr(a(4)), family)
        If Len(firstSeen) > 0 And (Len(a(5)) = 0 Or firstSeen < a(5)) Then a(5) = firstSeen
        If lastSeen > a(6) Then a(6) = lastSeen
        If InStr(1, a(7), platform, vbTextCompare) = 0 Then a(7) = a(7) & "; " & platform
        If Len(ref) > 0 And InStr(1, a(8), ref, vbTextCompare) = 0 And Len(a(8)) < 1500 Then a(8) = Cat(CStr(a(8)), ref)
        If Len(ctx) > 0 And InStr(1, a(9), ctx, vbTextCompare) = 0 And Len(a(9)) < 1500 Then a(9) = Cat(CStr(a(9)), ctx)
        gHunt(k) = a
    End If
End Sub

Private Function HashType(ByVal h As String) As String
    Select Case Len(h)
        Case 32: HashType = "MD5"
        Case 40: HashType = "SHA1"
        Case 64: HashType = "SHA256"
        Case 128: HashType = "SHA512"
        Case Else: HashType = "HASH"
    End Select
End Function

' ---------------------------------------------------------------- Open Source: AlienVault OTX
Private Sub Hunt_OTX(ByVal nm As String, ByVal maxPer As Long)
    Dim k As String, hdr As Variant, st As Long, txt As String, j As Object, pulses As Object, p As Variant
    Dim inds As Object, ind As Variant, adv As String, attributed As Boolean, typ As String, n As Long
    Dim maxPulses As Long, pid As String, pname As String, active As Boolean
    On Error GoTo fail
    k = Cfg("OTX_API_KEY")
    If Len(k) > 0 Then hdr = Array("X-OTX-API-KEY", k) Else hdr = Empty
    maxPulses = Val(Cfg("HUNT_OTX_MAX_PULSES")): If maxPulses <= 0 Then maxPulses = 15
    txt = Http("GET", "https://otx.alienvault.com/api/v1/search/pulses?q=" & Enc(nm) & "&limit=" & maxPulses & "&page=1&sort=-modified", hdr, "", st)
    If st <> 200 Then gHuntErr = Cat(gHuntErr, "OTX search HTTP " & st & IIf(st = 403 Or st = 401, " (add OTX_API_KEY)", "")): Exit Sub
    Set j = ParseJson(txt)
    Set pulses = JObj(j, "results")
    If pulses Is Nothing Then Exit Sub
    For Each p In pulses
        If n >= maxPer Then Exit For
        pid = JS(p, "id"): pname = JS(p, "name"): adv = JS(p, "adversary")
        attributed = False
        If Len(adv) > 2 Then attributed = (InStr(1, adv, nm, vbTextCompare) > 0 Or InStr(1, nm, adv, vbTextCompare) > 0)
        txt = Http("GET", "https://otx.alienvault.com/api/v1/pulses/" & pid & "/indicators?limit=" & MinL(maxPer, 1000) & "&page=1", hdr, "", st)
        If st = 200 Then
            Set inds = JObj(ParseJson(txt), "results")
            If Not inds Is Nothing Then
                For Each ind In inds
                    Select Case JS(ind, "type")
                        Case "IPv4": typ = "IP"
                        Case "IPv6": typ = "IPV6"
                        Case "domain", "hostname": typ = "DOMAIN"
                        Case "URL", "URI": typ = "URL"
                        Case "FileHash-MD5": typ = "MD5"
                        Case "FileHash-SHA1": typ = "SHA1"
                        Case "FileHash-SHA256": typ = "SHA256"
                        Case Else: typ = ""
                    End Select
                    If Len(typ) > 0 Then
                        active = (JS(ind, "is_active") <> "0" And JS(ind, "is_active") <> "false")
                        AddHuntIOC JS(ind, "indicator"), typ, IIf(attributed And active, "Malicious", "Suspicious"), _
                                   IIf(attributed, 75, 50), "", Left$(JS(ind, "created"), 10), "", "AlienVault OTX", _
                                   "https://otx.alienvault.com/pulse/" & pid, _
                                   IIf(attributed, "Pulse attributed to " & adv & ": ", "Keyword match: ") & Left$(pname, 120)
                        n = n + 1
                        If n >= maxPer Then Exit For
                    End If
                Next ind
            End If
        End If
    Next p
    Exit Sub
fail:
    gHuntErr = Cat(gHuntErr, "OTX: " & Err.Description)
End Sub

' ---------------------------------------------------------------- Open Source: ThreatFox
Private Sub Hunt_ThreatFox(ByVal nm As String, ByVal maxPer As Long)
    Dim st As Long, txt As String, j As Object, data As Object, it As Variant, ioc As String, typ As String
    Dim conf As Long, n As Long
    On Error GoTo fail
    txt = Http("POST", "https://threatfox-api.abuse.ch/api/v1/", Array("Auth-Key", Cfg("ABUSECH_AUTH_KEY"), "Content-Type", "application/json"), _
               "{""query"":""taginfo"",""tag"":""" & JEsc(nm) & """,""limit"":" & MinL(maxPer, 1000) & "}", st)
    If st <> 200 Then gHuntErr = Cat(gHuntErr, "ThreatFox HTTP " & st): Exit Sub
    Set j = ParseJson(txt)
    If JS(j, "query_status") <> "ok" Then Exit Sub
    Set data = JObj(j, "data")
    If data Is Nothing Then Exit Sub
    For Each it In data
        ioc = JS(it, "ioc")
        Select Case JS(it, "ioc_type")
            Case "ip:port"
                typ = "IP"
                If InStr(ioc, "]:") > 0 Then
                    ioc = Mid$(ioc, 2, InStr(ioc, "]:") - 2): typ = "IPV6"
                ElseIf InStrRev(ioc, ":") > 0 And InStr(ioc, ".") > 0 Then
                    ioc = Left$(ioc, InStrRev(ioc, ":") - 1)
                End If
            Case "domain": typ = "DOMAIN"
            Case "url": typ = "URL"
            Case "md5_hash": typ = "MD5"
            Case "sha1_hash": typ = "SHA1"
            Case "sha256_hash": typ = "SHA256"
            Case Else: typ = UCase$(JS(it, "ioc_type"))
        End Select
        conf = Val(JS(it, "confidence_level"))
        AddHuntIOC ioc, typ, IIf(conf >= 75, "Malicious", "Suspicious"), conf, JS(it, "malware_printable"), _
                   Left$(JS(it, "first_seen"), 10), Left$(JS(it, "last_seen"), 10), "ThreatFox", _
                   "https://threatfox.abuse.ch/ioc/" & JS(it, "id") & "/", JS(it, "threat_type") & " (confidence " & conf & "%)"
        n = n + 1
        If n >= maxPer Then Exit For
    Next it
    Exit Sub
fail:
    gHuntErr = Cat(gHuntErr, "ThreatFox: " & Err.Description)
End Sub

' ---------------------------------------------------------------- Open Source: MalwareBazaar
Private Sub Hunt_MalwareBazaar(ByVal nm As String, ByVal maxPer As Long)
    Dim st As Long, txt As String, j As Object, data As Object, it As Variant, n As Long, h As String
    On Error GoTo fail
    txt = Http("POST", "https://mb-api.abuse.ch/api/v1/", Array("Auth-Key", Cfg("ABUSECH_AUTH_KEY"), "Content-Type", "application/x-www-form-urlencoded"), _
               "query=get_taginfo&tag=" & Enc(nm) & "&limit=" & MinL(maxPer, 1000), st)
    If st <> 200 Then gHuntErr = Cat(gHuntErr, "MalwareBazaar HTTP " & st): Exit Sub
    Set j = ParseJson(txt)
    If JS(j, "query_status") <> "ok" Then Exit Sub
    Set data = JObj(j, "data")
    If data Is Nothing Then Exit Sub
    For Each it In data
        h = JS(it, "sha256_hash")
        If Len(h) > 0 Then
            AddHuntIOC h, "SHA256", "Malicious", 100, JS(it, "signature"), Left$(JS(it, "first_seen"), 10), _
                       Left$(JS(it, "last_seen"), 10), "MalwareBazaar", "https://bazaar.abuse.ch/sample/" & h & "/", _
                       "Malware sample: " & JS(it, "file_name") & " (" & JS(it, "file_type") & ")"
            n = n + 1
            If n >= maxPer Then Exit For
        End If
    Next it
    Exit Sub
fail:
    gHuntErr = Cat(gHuntErr, "MalwareBazaar: " & Err.Description)
End Sub

' ---------------------------------------------------------------- Open Source: URLhaus
Private Sub Hunt_URLhaus(ByVal nm As String, ByVal maxPer As Long)
    Dim st As Long, txt As String, j As Object, data As Object, it As Variant, n As Long, online As Boolean
    On Error GoTo fail
    txt = Http("POST", "https://urlhaus-api.abuse.ch/v1/tag/", Array("Auth-Key", Cfg("ABUSECH_AUTH_KEY"), "Content-Type", "application/x-www-form-urlencoded"), _
               "tag=" & Enc(nm), st)
    If st <> 200 Then gHuntErr = Cat(gHuntErr, "URLhaus HTTP " & st): Exit Sub
    Set j = ParseJson(txt)
    If JS(j, "query_status") <> "ok" Then Exit Sub
    Set data = JObj(j, "urls")
    If data Is Nothing Then Exit Sub
    For Each it In data
        online = (JS(it, "url_status") = "online")
        AddHuntIOC JS(it, "url"), "URL", IIf(online, "Malicious", "Suspicious"), IIf(online, 90, 50), JS(it, "threat"), _
                   Left$(JS(it, "dateadded"), 10), Left$(JS(it, "last_online"), 10), "URLhaus", JS(it, "urlhaus_reference"), _
                   "URL status: " & JS(it, "url_status")
        n = n + 1
        If n >= maxPer Then Exit For
    Next it
    Exit Sub
fail:
    gHuntErr = Cat(gHuntErr, "URLhaus: " & Err.Description)
End Sub

' ---------------------------------------------------------------- Recorded Future
Private Sub Hunt_RF(names() As String, ByVal overrideId As String, ByVal timeframe As String, ByVal maxPer As Long)
    Dim key As String, base As String, ids As Collection, i As Long, nm As String, st As Long, txt As String
    Dim j As Object, m As Object, idPair As Variant, body As String, dataNode As Object, results As Collection
    Dim res As Variant, links As Object, lk As Variant, atts As Object, at As Variant, risk As Long, crit As String
    Dim typ As String, ioc As String, verdict As String, actorName As String, rid As String
    On Error GoTo fail
    key = Cfg("RF_API_KEY")
    base = Cfg("RF_API_BASE"): If Len(base) = 0 Then base = "https://api.recordedfuture.com"
    If Right$(base, 1) = "/" Then base = Left$(base, Len(base) - 1)
    If Len(timeframe) = 0 Then timeframe = "-365d"
    Set ids = New Collection

    ' 1) resolve actor name(s) -> RF entity IDs
    If Len(overrideId) > 0 Then
        ids.Add Array(overrideId, "RF entity " & overrideId)
        gHuntInfo = Cat(gHuntInfo, "Using RF entity ID " & overrideId)
    Else
        For i = 0 To UBound(names)
            nm = Trim$(names(i))
            If Len(nm) > 0 Then
                Application.StatusBar = "Recorded Future: matching threat actor '" & nm & "'..."
                DoEvents
                txt = Http("POST", base & "/entity-match/match", Array("X-RFToken", key, "Content-Type", "application/json"), _
                           "{""name"":""" & JEsc(nm) & """,""type"":[""Organization"",""Person""],""limit"":5}", st)
                If st = 200 Then
                    Set m = ParseJson(txt)
                    If Len(JS(m, "0.id")) > 0 Then
                        ids.Add Array(JS(m, "0.id"), JS(m, "0.name"))
                        gHuntInfo = Cat(gHuntInfo, "RF matched '" & nm & "' -> " & JS(m, "0.name") & " (" & JS(m, "0.type") & ", id " & JS(m, "0.id") & ")")
                    Else
                        gHuntErr = Cat(gHuntErr, "RF: no threat actor found for '" & nm & "' - try another alias or set the RF entity ID in B8")
                    End If
                Else
                    gHuntErr = Cat(gHuntErr, "RF entity match HTTP " & st & IIf(st = 401 Or st = 403, " (check RF_API_KEY)", ""))
                End If
            End If
        Next i
    End If

    ' 2) validated IOCs linked to each actor (Links API, with per-IOC risk)
    For Each idPair In ids
        rid = idPair(0): actorName = idPair(1)
        Application.StatusBar = "Recorded Future: collecting IOCs linked to " & actorName & "..."
        DoEvents
        body = "{""entities"":[""" & JEsc(rid) & """]," & _
               """filters"":{""entity_types"":[""type:IpAddress"",""type:InternetDomainName"",""type:URL"",""type:Hash""]," & _
               """sources"":[""technical"",""insikt""],""technical"":{""timeframe"":""" & JEsc(timeframe) & """}}," & _
               """limits"":{""search_scope"":""large"",""per_entity_type"":" & maxPer & "}}"
        txt = Http("POST", base & "/links/search", Array("X-RFToken", key, "Content-Type", "application/json"), body, st)
        If st <> 200 Then
            gHuntErr = Cat(gHuntErr, "RF Links HTTP " & st & IIf(st = 401 Or st = 403, " (token may lack the Links API entitlement)", ""))
        Else
            Set j = ParseJson(txt)
            Set results = New Collection
            Set dataNode = JObj(j, "data")
            If Not dataNode Is Nothing Then
                If TypeName(dataNode) = "Collection" Then
                    For Each res In dataNode
                        results.Add res
                    Next res
                Else
                    results.Add dataNode
                End If
            End If
            For Each res In results
                If Len(JS(res, "error.message")) > 0 Then gHuntErr = Cat(gHuntErr, "RF Links: " & JS(res, "error.message"))
                Set links = JObj(res, "links")
                If Not links Is Nothing Then
                    For Each lk In links
                        risk = 0: crit = ""
                        Set atts = JObj(lk, "attributes")
                        If Not atts Is Nothing Then
                            For Each at In atts
                                If JS(at, "id") = "risk_score" Then risk = Val(JS(at, "value"))
                                If JS(at, "id") = "criticality" Then crit = JS(at, "value")
                            Next at
                        End If
                        ioc = JS(lk, "name")
                        Select Case JS(lk, "type")
                            Case "type:IpAddress": typ = IIf(InStr(ioc, ":") > 0, "IPV6", "IP")
                            Case "type:InternetDomainName": typ = "DOMAIN"
                            Case "type:URL": typ = "URL"
                            Case "type:Hash": typ = HashType(ioc)
                            Case Else: typ = ""
                        End Select
                        If risk >= 65 Then
                            verdict = "Malicious"
                        ElseIf risk >= 25 Then
                            verdict = "Suspicious"
                        Else
                            verdict = ""
                            If Len(typ) > 0 Then gLowRisk = gLowRisk + 1
                        End If
                        If Len(verdict) > 0 Then
                            AddHuntIOC ioc, typ, verdict, risk, "", "", "", "Recorded Future", _
                                       "https://app.recordedfuture.com/live/sc/entity/" & Enc(JS(lk, "id")), _
                                       IIf(Len(crit) > 0, crit & " - ", "") & JS(lk, "source") & " link to " & actorName
                        End If
                    Next lk
                End If
            Next res
        End If
    Next idPair
    Exit Sub
fail:
    gHuntErr = Cat(gHuntErr, "Recorded Future: " & Err.Description)
End Sub

' ---------------------------------------------------------------- hunt output
Private Sub WriteHuntResults(ByVal huntId As String, ByVal started As Date, ByVal actorTxt As String, ByVal mode As String, _
                             ByVal keep As Boolean, ByRef nMal As Long, ByRef nSus As Long)
    Dim loM As ListObject, loS As ListObject, dm() As Variant, ds() As Variant, k As Variant, a As Variant
    Dim im As Long, isus As Long, c As Long, rowVals As Variant
    Set loM = ThisWorkbook.Worksheets(SH_HMAL).ListObjects(1)
    Set loS = ThisWorkbook.Worksheets(SH_HSUS).ListObjects(1)
    If Not keep Then
        ClearTable loM
        ClearTable loS
    End If
    nMal = 0: nSus = 0
    For Each k In gHunt.Keys
        a = gHunt(k)
        If a(2) = "Malicious" Then nMal = nMal + 1 Else nSus = nSus + 1
    Next k
    If nMal > 0 Then ReDim dm(1 To nMal, 1 To loM.ListColumns.Count)
    If nSus > 0 Then ReDim ds(1 To nSus, 1 To loS.ListColumns.Count)
    For Each k In gHunt.Keys
        a = gHunt(k)
        ' Hunted At, Hunt ID, Threat Actor, Source, IOC, Type, Verdict, Score, Malware Family, First Seen, Last Seen, Found By, Reference, Context
        rowVals = Array(started, huntId, actorTxt, mode, a(0), a(1), a(2), a(3), a(4), a(5), a(6), a(7), a(8), a(9))
        If a(2) = "Malicious" Then
            im = im + 1
            For c = 0 To UBound(rowVals)
                If c + 1 <= loM.ListColumns.Count Then dm(im, c + 1) = SafeVal(rowVals(c))
            Next c
        Else
            isus = isus + 1
            For c = 0 To UBound(rowVals)
                If c + 1 <= loS.ListColumns.Count Then ds(isus, c + 1) = SafeVal(rowVals(c))
            Next c
        End If
    Next k
    If nMal > 0 Then AppendTable loM, dm: SortByScore loM
    If nSus > 0 Then AppendTable loS, ds: SortByScore loS
End Sub

Private Sub ClearTable(lo As ListObject)
    On Error Resume Next
    If Not lo.DataBodyRange Is Nothing Then lo.DataBodyRange.Delete
    On Error GoTo 0
End Sub

Private Sub SortByScore(lo As ListObject)
    On Error Resume Next
    With lo.Sort
        .SortFields.Clear
        .SortFields.Add Key:=lo.ListColumns("Hunted At").DataBodyRange, Order:=xlDescending
        .SortFields.Add Key:=lo.ListColumns("Score").DataBodyRange, Order:=xlDescending
        .Header = xlYes
        .Apply
    End With
    On Error GoTo 0
End Sub

Private Sub WriteHuntSummary(ws As Worksheet, ByVal huntId As String, ByVal started As Date, ByVal actorTxt As String, _
                             ByVal mode As String, ByVal secs As Double)
    Dim plats As Variant, i As Long
    ws.Range("B11").Value = huntId
    ws.Range("B12").Value = actorTxt
    ws.Range("B13").Value = mode
    ws.Range("B14").Value = started
    ws.Range("B15").Value = Round(secs, 1)
    ws.Range("B16").Value = SafeVal(IIf(Len(gHuntInfo) > 0, gHuntInfo, "-") & IIf(gLowRisk > 0, " | " & gLowRisk & " low-risk RF links ignored (risk < 25)", ""))
    ws.Range("B17").Value = SafeVal(IIf(Len(gHuntErr) > 0, gHuntErr, "none"))
    plats = Array("AlienVault OTX", "ThreatFox", "MalwareBazaar", "URLhaus", "Recorded Future")
    For i = 0 To UBound(plats)
        ws.Cells(21 + i, 7).Value = gHuntStats(plats(i) & "|Malicious") + 0
        ws.Cells(21 + i, 8).Value = gHuntStats(plats(i) & "|Suspicious") + 0
    Next i
    Application.Calculate
End Sub

Public Sub UseHuntOpenSource()
    ThisWorkbook.Worksheets(SH_HUNT).Range("B4").Value = MODE_OSINT
End Sub

Public Sub UseHuntRecordedFuture()
    ThisWorkbook.Worksheets(SH_HUNT).Range("B4").Value = MODE_RF
End Sub

Public Sub ClearHuntResults()
    If MsgBox("Clear all rows on '" & SH_HMAL & "' and '" & SH_HSUS & "'?", vbQuestion + vbYesNo) <> vbYes Then Exit Sub
    ClearTable ThisWorkbook.Worksheets(SH_HMAL).ListObjects(1)
    ClearTable ThisWorkbook.Worksheets(SH_HSUS).ListObjects(1)
End Sub

' Copies the malicious IOCs of the latest hunt into the IOC Input sheet, ready for full enrichment.
Public Sub CopyHuntToInput()
    Dim lo As ListObject, v As Variant, ids As Variant, wsI As Worksheet, r As Long, i As Long, n As Long, lastHunt As String
    Set lo = ThisWorkbook.Worksheets(SH_HMAL).ListObjects(1)
    If lo.DataBodyRange Is Nothing Then MsgBox "No malicious IOCs to copy - run a hunt first.", vbInformation: Exit Sub
    lastHunt = CStr(ThisWorkbook.Worksheets(SH_HUNT).Range("B11").Value)
    v = lo.ListColumns("IOC").DataBodyRange.Value
    ids = lo.ListColumns("Hunt ID").DataBodyRange.Value
    Set wsI = ThisWorkbook.Worksheets(SH_IOC)
    r = wsI.Cells(wsI.Rows.Count, 1).End(xlUp).Row + 1
    If r < FIRST_IOC_ROW Then r = FIRST_IOC_ROW
    If Not IsArray(v) Then
        If Len(CStr(v)) > 0 Then wsI.Cells(r, 1).Value = v: n = 1
    Else
        For i = 1 To UBound(v, 1)
            If Len(CStr(v(i, 1))) > 0 And (Len(lastHunt) = 0 Or CStr(ids(i, 1)) = lastHunt) Then
                wsI.Cells(r, 1).Value = v(i, 1): r = r + 1: n = n + 1
            End If
        Next i
    End If
    wsI.Activate
    MsgBox n & " malicious IOC(s) copied to '" & SH_IOC & "'. Choose the source in B2 and click Enrich IOCs.", vbInformation
End Sub

'==================================================================================================
'  BLOCK REGISTER
'  'Block Register' sheet: A9.. IOCs confirmed by the blocking team, B3 BMC Remedy ticket (required),
'  B4 blocked by, B5 note. Updates tblBlocked ('Blocked IOCs': latest Remedy ticket + every Remedy ticket ever
'  used for the IOC + audit History) and the Block Status / Blocked At / BMC Remedy Ticket of every Master record.
'==================================================================================================
Public Sub MarkBlocked()
    ProcessBlock "Blocked"
End Sub

Public Sub MarkUnblocked()
    If MsgBox("Mark the listed IOCs as UNBLOCKED?", vbQuestion + vbYesNo) <> vbYes Then Exit Sub
    ProcessBlock "Unblocked"
End Sub

Private Sub ProcessBlock(ByVal status As String)
    Dim ws As Worksheet, lo As ListObject, loM As ListObject, bidx As Object, prior As Object, mrows As Object
    Dim lastRow As Long, r As Long, raw As String, ioc As String, typ As String, ticket As String, by_ As String, note As String
    Dim whenNow As Date, seen As Object, newRows As Collection, a As Variant, p As Variant, rowNo As Long, i As Long
    Dim cS As Long, cF As Long, cU As Long, cT As Long, cB As Long, cN As Long, cV As Long, cC As Long, cH As Long
    Dim mB As Long, mA As Long, mT As Long, result As String, lastV As String, nTimes As Long, data() As Variant
    Dim nNew As Long, nUpd As Long, nNotMaster As Long, ev As String, v As Variant, cA As Long, cI As Long, cY As Long
    Dim allT As String

    Set ws = ThisWorkbook.Worksheets(SH_BLKIN)
    MigrateRemedy
    ticket = NormRemedy(CStr(ws.Range("B3").Value)): by_ = Trim$(CStr(ws.Range("B4").Value)): note = Trim$(CStr(ws.Range("B5").Value))
    lastRow = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    If lastRow < FIRST_BLOCK_ROW Then
        MsgBox "Paste the IOCs confirmed by the blocking team in column A (from row " & FIRST_BLOCK_ROW & ").", vbExclamation
        Exit Sub
    End If
    If Len(ticket) = 0 Then
        MsgBox "Enter the BMC Remedy ticket number in B3 (for example INC000012345678 or CRQ000000123456)." & vbLf & _
               "It is required and is stored with every IOC in 'Blocked IOCs' and on the Master records.", vbExclamation, "BMC Remedy ticket required"
        Application.Goto ws.Range("B3")
        Exit Sub
    End If
    If Not IsRemedyTicket(ticket) Then
        If MsgBox("'" & ticket & "' does not look like a BMC Remedy ticket (expected e.g. INC000012345678, CRQ000000123456)." & _
                  vbLf & vbLf & "Use it anyway?", vbQuestion + vbYesNo, "BMC Remedy ticket") <> vbYes Then Application.Goto ws.Range("B3"): Exit Sub
    End If
    ws.Range("B3").Value = ticket

    Application.ScreenUpdating = False
    Set lo = ThisWorkbook.Worksheets(SH_BLK).ListObjects(1)
    Set loM = ThisWorkbook.Worksheets(SH_MASTER).ListObjects(1)
    Set bidx = BlockIndex(lo)
    Set prior = PriorIndex(loM)
    Set mrows = MasterRows(loM)
    Set seen = CreateObject("Scripting.Dictionary")
    Set newRows = New Collection
    whenNow = Now
    cS = lo.ListColumns("Status").Index: cF = lo.ListColumns("First Blocked").Index: cU = lo.ListColumns("Last Updated").Index
    cT = TicketCol(lo): cA = HdrIdx(lo, "All Remedy Tickets"): cB = lo.ListColumns("Blocked By").Index: cN = lo.ListColumns("Note").Index
    cI = lo.ListColumns("IOC").Index: cY = lo.ListColumns("Type").Index
    cV = lo.ListColumns("Last Verdict").Index: cC = lo.ListColumns("Times Checked").Index: cH = lo.ListColumns("History").Index
    mB = loM.ListColumns("Block Status").Index + loM.Range.Column - 1
    mA = loM.ListColumns("Blocked At").Index + loM.Range.Column - 1
    mT = TicketCol(loM) + loM.Range.Column - 1
    ev = Format(whenNow, "yyyy-mm-dd hh:nn") & " " & status & " (Remedy " & ticket & ")" & IIf(Len(by_) > 0, " by " & by_, "")
    ws.Range(ws.Cells(FIRST_BLOCK_ROW, 2), ws.Cells(lastRow, 3)).ClearContents

    For r = FIRST_BLOCK_ROW To lastRow
        raw = Trim$(CStr(ws.Cells(r, 1).Value))
        If Len(raw) = 0 Then GoTo nextRow
        ioc = Refang(raw): typ = IocType(ioc)
        If typ <> "url" Then ioc = LCase$(ioc)
        If typ = "unknown" Then ws.Cells(r, 2).Value = "Not a valid IOC - skipped": GoTo nextRow
        If seen.Exists(ioc) Then ws.Cells(r, 2).Value = "Duplicate in list": GoTo nextRow
        seen.Add ioc, True
        lastV = "": nTimes = 0
        If prior.Exists(ioc) Then a = prior(ioc): nTimes = a(0): lastV = CStr(a(1))
        If nTimes = 0 Then nNotMaster = nNotMaster + 1

        If bidx.Exists(ioc) Then
            a = bidx(ioc): rowNo = a(4)
            If a(0) = status Then
                result = "Already " & LCase$(status) & " - details updated"
            Else
                result = status
            End If
            With lo.Parent
                .Cells(rowNo, lo.Range.Column + cS - 1).Value = status
                If status = "Blocked" And a(0) <> "Blocked" Then .Cells(rowNo, lo.Range.Column + cF - 1).Value = whenNow
                .Cells(rowNo, lo.Range.Column + cU - 1).Value = whenNow
                .Cells(rowNo, lo.Range.Column + cT - 1).Value = SafeVal(ticket)
                If cA > 0 Then
                    allT = MergeTickets(CStr(.Cells(rowNo, lo.Range.Column + cA - 1).Value), ticket)
                    .Cells(rowNo, lo.Range.Column + cA - 1).Value = SafeVal(allT)
                End If
                .Cells(rowNo, lo.Range.Column + cB - 1).Value = SafeVal(by_)
                .Cells(rowNo, lo.Range.Column + cN - 1).Value = SafeVal(note)
                .Cells(rowNo, lo.Range.Column + cV - 1).Value = lastV
                .Cells(rowNo, lo.Range.Column + cC - 1).Value = nTimes
                .Cells(rowNo, lo.Range.Column + cH - 1).Value = SafeVal(Left$(CStr(.Cells(rowNo, lo.Range.Column + cH - 1).Value) & " | " & ev, 32000))
            End With
            nUpd = nUpd + 1
        Else
            result = IIf(status = "Blocked", "Blocked", "Unblocked (was not in register)")
            ' column-index pairs, so the row fits both the old and the new 'Blocked IOCs' layout
            newRows.Add Array(cI, ioc, cY, UCase$(typ), cS, status, cF, IIf(status = "Blocked", whenNow, Empty), cU, whenNow, _
                              cT, SafeVal(ticket), cA, SafeVal(ticket), cB, SafeVal(by_), cN, SafeVal(note), cV, lastV, _
                              cC, nTimes, cH, ev)
            nNew = nNew + 1
        End If

        ' every Master record of this IOC
        If mrows.Exists(ioc) Then
            For Each p In Split(mrows(ioc), ",")
                loM.Parent.Cells(CLng(p), mB).Value = status
                If status = "Blocked" Then
                    If Len(CStr(loM.Parent.Cells(CLng(p), mA).Value)) = 0 Then loM.Parent.Cells(CLng(p), mA).Value = whenNow
                End If
                If mT >= loM.Range.Column Then loM.Parent.Cells(CLng(p), mT).Value = SafeVal(ticket)
            Next p
        End If
        ws.Cells(r, 2).Value = result
        ws.Cells(r, 3).Value = IIf(nTimes > 0, "Checked " & nTimes & "x - last verdict " & lastV, "Never checked in Master")
nextRow:
    Next r

    If newRows.Count > 0 Then
        ReDim data(1 To newRows.Count, 1 To lo.ListColumns.Count)
        For i = 1 To newRows.Count
            v = newRows(i)
            For rowNo = 0 To UBound(v) - 1 Step 2
                If v(rowNo) > 0 And v(rowNo) <= lo.ListColumns.Count Then data(i, v(rowNo)) = v(rowNo + 1)
            Next rowNo
        Next i
        AppendTable lo, data
    End If
    RefreshDashboard
    Application.ScreenUpdating = True
    ws.Activate
    MsgBox seen.Count & " IOC(s) marked " & status & " under BMC Remedy ticket " & ticket & vbLf & vbLf & _
           "New in register: " & nNew & "   |   Updated: " & nUpd & vbLf & _
           "Never checked in Master: " & nNotMaster & vbLf & vbLf & _
           "Master records and the 'Blocked IOCs' register were updated. Future checks of these IOCs will show the status.", _
           vbInformation, "Block Register"
End Sub

' ioc -> "row,row,..." for every Master record
Private Function MasterRows(lo As ListObject) As Object
    Dim d As Object, iocs As Variant, i As Long, k As String
    Set d = CreateObject("Scripting.Dictionary")
    Set MasterRows = d
    If lo.DataBodyRange Is Nothing Then Exit Function
    iocs = ColVals(lo, "IOC")
    For i = 1 To UBound(iocs, 1)
        k = CStr(iocs(i, 1))
        If Len(k) > 0 Then
            If d.Exists(k) Then d(k) = d(k) & "," & (lo.DataBodyRange.Row + i - 1) Else d(k) = CStr(lo.DataBodyRange.Row + i - 1)
        End If
    Next i
End Function

Public Sub ClearBlockInput()
    Dim ws As Worksheet, last As Long
    Set ws = ThisWorkbook.Worksheets(SH_BLKIN)
    last = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    If last < FIRST_BLOCK_ROW Then last = FIRST_BLOCK_ROW
    ws.Range(ws.Cells(FIRST_BLOCK_ROW, 1), ws.Cells(last, 3)).ClearContents
    ws.Range("B3:B5").ClearContents
End Sub

' Copies the Malicious IOCs from the IOC Input results that are NOT yet blocked - send these to the blocking team.
Public Sub CopyMaliciousNotBlocked()
    Dim ws As Worksheet, last As Long, r As Long, txt As String, n As Long, dobj As Object
    Set ws = ThisWorkbook.Worksheets(SH_IOC)
    last = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
    For r = FIRST_IOC_ROW To last
        If CStr(ws.Cells(r, 3).Value) = "Malicious" And Left$(CStr(ws.Cells(r, 7).Value), 7) <> "Blocked" Then
            txt = txt & Refang(CStr(ws.Cells(r, 1).Value)) & vbCrLf: n = n + 1
        End If
    Next r
    If n = 0 Then MsgBox "No Malicious IOCs waiting for blocking in the current results.", vbInformation: Exit Sub
    On Error Resume Next
    Set dobj = CreateObject("new:{1C3B4210-F441-11CE-B9EA-00AA006B1A69}")
    dobj.SetText txt
    dobj.PutInClipboard
    If Err.Number <> 0 Then
        Err.Clear
        MsgBox "Could not access the clipboard. Malicious IOCs not yet blocked:" & vbLf & vbLf & Left$(txt, 900), vbInformation
    Else
        MsgBox n & " Malicious IOC(s) not yet blocked copied to the clipboard - paste them into your blocking request." & vbLf & _
               "When the blocking team confirms, paste them on '" & SH_BLKIN & "' and click Mark as Blocked.", vbInformation
    End If
    On Error GoTo 0
End Sub

'==================================================================================================
'  IOC HELPERS
'==================================================================================================
Private Function Refang(ByVal s As String) As String
    s = Trim$(s)
    s = Replace(s, "[.]", "."): s = Replace(s, "(.)", "."): s = Replace(s, "{.}", "."): s = Replace(s, "[dot]", ".", , , vbTextCompare)
    s = Replace(s, "[:]", ":"): s = Replace(s, "[://]", "://")
    If LCase$(Left$(s, 4)) = "hxxp" Then s = "http" & Mid$(s, 5)
    If LCase$(Left$(s, 3)) = "fxp" Then s = "ftp" & Mid$(s, 4)
    Refang = s
End Function

Private Function IocType(ByVal s As String) As String
    Dim re As Object
    Set re = CreateObject("VBScript.RegExp")
    re.IgnoreCase = True
    re.Pattern = "^[a-f0-9]+$"
    If re.Test(s) Then
        Select Case Len(s)
            Case 32: IocType = "md5": Exit Function
            Case 40: IocType = "sha1": Exit Function
            Case 64: IocType = "sha256": Exit Function
            Case 128: IocType = "sha512": Exit Function
        End Select
    End If
    re.Pattern = "^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$"
    If re.Test(s) Then IocType = "ip": Exit Function
    re.Pattern = "^[0-9a-f:]+$"
    If InStr(s, ":") > 0 And re.Test(s) And Len(s) >= 3 Then IocType = "ipv6": Exit Function
    re.Pattern = "^(https?|ftp)://[^\s]+$"
    If re.Test(s) Then IocType = "url": Exit Function
    re.Pattern = "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
    If re.Test(s) Then IocType = "domain": Exit Function
    IocType = "unknown"
End Function

Private Function IsPrivateIp(ByVal ip As String) As Boolean
    Dim p() As String
    If InStr(ip, ":") > 0 Then
        IsPrivateIp = (ip = "::1" Or LCase$(Left$(ip, 2)) = "fc" Or LCase$(Left$(ip, 2)) = "fd" Or LCase$(Left$(ip, 4)) = "fe80")
        Exit Function
    End If
    p = Split(ip, ".")
    Select Case Val(p(0))
        Case 10, 127, 0: IsPrivateIp = True
        Case 172: IsPrivateIp = (Val(p(1)) >= 16 And Val(p(1)) <= 31)
        Case 192: IsPrivateIp = (Val(p(1)) = 168)
        Case 169: IsPrivateIp = (Val(p(1)) = 254)
        Case 100: IsPrivateIp = (Val(p(1)) >= 64 And Val(p(1)) <= 127)
        Case Is >= 224: IsPrivateIp = True
    End Select
End Function

Private Function UrlHost(ByVal u As String) As String
    Dim s As String, p As Long
    p = InStr(u, "://"): If p > 0 Then s = Mid$(u, p + 3) Else s = u
    p = InStr(s, "/"): If p > 0 Then s = Left$(s, p - 1)
    p = InStr(s, "@"): If p > 0 Then s = Mid$(s, p + 1)
    If Left$(s, 1) <> "[" Then
        p = InStr(s, ":"): If p > 0 Then s = Left$(s, p - 1)
    End If
    UrlHost = LCase$(s)
End Function

Private Sub Bump(ByRef verdict As Integer, ByVal lvl As Integer)
    If lvl > verdict Then verdict = lvl
End Sub

Private Function VerdictName(ByVal v As Integer) As String
    Select Case v
        Case 4: VerdictName = "Malicious"
        Case 3: VerdictName = "Suspicious"
        Case 2: VerdictName = "Clean"
        Case Else: VerdictName = "No Hits"
    End Select
End Function

Private Function Cat(ByVal acc As String, ByVal s As String) As String
    If Len(s) = 0 Then Cat = acc: Exit Function
    If Len(acc) = 0 Then Cat = s Else Cat = acc & " | " & s
End Function

Private Function MaxL(ByVal a As Long, ByVal b As Long) As Long
    If a > b Then MaxL = a Else MaxL = b
End Function

Private Function MinL(ByVal a As Long, ByVal b As Long) As Long
    If a < b Then MinL = a Else MinL = b
End Function

Private Sub WaitSec(ByVal s As Double)
    Dim t As Double
    If s <= 0 Then Exit Sub
    t = Timer
    Do While Timer - t < s And Timer >= t
        DoEvents
    Loop
End Sub

'==================================================================================================
'  HTTP / ENCODING
'==================================================================================================
Private Function Http(ByVal method As String, ByVal url As String, ByVal hdrs As Variant, ByVal body As String, ByRef status As Long) As String
    Dim x As Object, i As Long
    On Error GoTo fail
    Set x = CreateObject("MSXML2.ServerXMLHTTP.6.0")
    x.setTimeouts 5000, 5000, gTimeout * 1000, gTimeout * 1000
    If Len(gProxy) > 0 Then x.setProxy 2, gProxy
    If gIgnoreSsl Then x.setOption 2, 13056
    x.Open method, url, False
    x.setRequestHeader "User-Agent", "SOC-CTI-IOC-Hub-Excel/1.1"
    x.setRequestHeader "Accept", "application/json"
    If IsArray(hdrs) Then
        For i = LBound(hdrs) To UBound(hdrs) - 1 Step 2
            x.setRequestHeader CStr(hdrs(i)), CStr(hdrs(i + 1))
        Next i
    End If
    If Len(body) > 0 Then x.send body Else x.send
    status = x.status
    Http = x.responseText
    Exit Function
fail:
    status = -1
    Http = Err.Description
End Function

Private Function Enc(ByVal s As String) As String
    On Error GoTo manual
    Enc = Application.WorksheetFunction.EncodeURL(s)
    Exit Function
manual:
    Dim i As Long, c As String, b() As Byte, out As String
    b = Utf8Bytes(s)
    For i = LBound(b) To UBound(b)
        c = Chr$(b(i))
        If c Like "[A-Za-z0-9._~-]" Then out = out & c Else out = out & "%" & Right$("0" & Hex$(b(i)), 2)
    Next i
    Enc = out
End Function

Private Function Utf8Bytes(ByVal s As String) As Byte()
    Dim st As Object, b() As Byte
    Set st = CreateObject("ADODB.Stream")
    st.Type = 2: st.Charset = "utf-8": st.Open
    st.WriteText s
    st.Position = 0: st.Type = 1: st.Position = 3          ' skip UTF-8 BOM
    b = st.Read
    st.Close
    Utf8Bytes = b
End Function

Private Function Base64Url(ByVal s As String) As String
    Dim xml As Object, el As Object, r As String
    Set xml = CreateObject("MSXML2.DOMDocument.6.0")
    Set el = xml.createElement("b64")
    el.DataType = "bin.base64"
    el.nodeTypedValue = Utf8Bytes(s)
    r = Replace(Replace(el.Text, vbLf, ""), vbCr, "")
    r = Replace(Replace(r, "+", "-"), "/", "_")
    Do While Right$(r, 1) = "="
        r = Left$(r, Len(r) - 1)
    Loop
    Base64Url = r
End Function

Private Function JEsc(ByVal s As String) As String
    s = Replace(s, "\", "\\"): s = Replace(s, """", "\""")
    s = Replace(s, vbCr, "\r"): s = Replace(s, vbLf, "\n"): s = Replace(s, vbTab, "\t")
    JEsc = s
End Function

Private Function SafeName(ByVal s As String) As String
    Dim i As Long, c As String, out As String
    For i = 1 To Len(s)
        c = Mid$(s, i, 1)
        If c Like "[A-Za-z0-9._-]" Then out = out & c Else out = out & "_"
    Next i
    SafeName = Left$(out, 100)
End Function

Private Sub MakeDir(ByVal p As String)
    If Len(Dir(p, vbDirectory)) = 0 Then MkDir p
End Sub

Private Sub WriteUtf8(ByVal path As String, ByVal text As String)
    Dim st As Object, bin As Object
    Set st = CreateObject("ADODB.Stream")
    st.Type = 2: st.Charset = "utf-8": st.Open
    st.WriteText text
    st.Position = 3                                  ' drop the BOM so YARA / Sigma tools read it cleanly
    Set bin = CreateObject("ADODB.Stream")
    bin.Type = 1: bin.Open
    st.CopyTo bin
    bin.SaveToFile path, 2
    bin.Close: st.Close
End Sub

'==================================================================================================
'  MINIMAL JSON PARSER  (objects -> Scripting.Dictionary, arrays -> Collection)
'==================================================================================================
Public Function ParseJson(ByVal s As String) As Object
    Dim v As Variant
    jsStr = s: jsPos = 1
    On Error GoTo bad
    JValueInto v
    If IsObject(v) Then Set ParseJson = v Else Set ParseJson = CreateObject("Scripting.Dictionary")
    Exit Function
bad:
    Set ParseJson = CreateObject("Scripting.Dictionary")
End Function

Private Sub JSkip()
    Do While jsPos <= Len(jsStr)
        Select Case Mid$(jsStr, jsPos, 1)
            Case " ", vbTab, vbCr, vbLf: jsPos = jsPos + 1
            Case Else: Exit Do
        End Select
    Loop
End Sub

Private Sub JValueInto(ByRef v As Variant)
    JSkip
    Select Case Mid$(jsStr, jsPos, 1)
        Case "{": Set v = JObject()
        Case "[": Set v = JArray()
        Case """": v = JString()
        Case "t": jsPos = jsPos + 4: v = True
        Case "f": jsPos = jsPos + 5: v = False
        Case "n": jsPos = jsPos + 4: v = Null
        Case Else: v = JNumber()
    End Select
End Sub

Private Function JObject() As Object
    Dim d As Object, k As String, v As Variant
    Set d = CreateObject("Scripting.Dictionary")
    jsPos = jsPos + 1
    JSkip
    If Mid$(jsStr, jsPos, 1) = "}" Then jsPos = jsPos + 1: Set JObject = d: Exit Function
    Do
        JSkip
        k = JString()
        JSkip
        jsPos = jsPos + 1                      ' ':'
        JValueInto v
        If d.Exists(k) Then d.Remove k
        d.Add k, v
        JSkip
        If Mid$(jsStr, jsPos, 1) = "," Then
            jsPos = jsPos + 1
        Else
            jsPos = jsPos + 1                  ' '}'
            Exit Do
        End If
    Loop
    Set JObject = d
End Function

Private Function JArray() As Collection
    Dim c As New Collection, v As Variant
    jsPos = jsPos + 1
    JSkip
    If Mid$(jsStr, jsPos, 1) = "]" Then jsPos = jsPos + 1: Set JArray = c: Exit Function
    Do
        JValueInto v
        c.Add v
        JSkip
        If Mid$(jsStr, jsPos, 1) = "," Then
            jsPos = jsPos + 1
        Else
            jsPos = jsPos + 1                  ' ']'
            Exit Do
        End If
    Loop
    Set JArray = c
End Function

Private Function JString() As String
    Dim out As String, q As Long, b As Long, c As String
    jsPos = jsPos + 1                          ' opening quote
    Do
        q = InStr(jsPos, jsStr, """")
        b = InStr(jsPos, jsStr, "\")
        If q = 0 Then out = out & Mid$(jsStr, jsPos): jsPos = Len(jsStr) + 1: Exit Do
        If b = 0 Or q < b Then
            out = out & Mid$(jsStr, jsPos, q - jsPos)
            jsPos = q + 1
            Exit Do
        End If
        out = out & Mid$(jsStr, jsPos, b - jsPos)
        c = Mid$(jsStr, b + 1, 1)
        Select Case c
            Case """", "\", "/": out = out & c
            Case "n": out = out & vbLf
            Case "r": out = out & vbCr
            Case "t": out = out & vbTab
            Case "b": out = out & Chr$(8)
            Case "f": out = out & Chr$(12)
            Case "u": out = out & ChrW$(CLng("&H" & Mid$(jsStr, b + 2, 4))): b = b + 4
        End Select
        jsPos = b + 2
    Loop
    JString = out
End Function

Private Function JNumber() As Variant
    Dim st As Long
    st = jsPos
    Do While jsPos <= Len(jsStr) And InStr("+-0123456789.eE", Mid$(jsStr, jsPos, 1)) > 0
        jsPos = jsPos + 1
    Loop
    JNumber = Val(Mid$(jsStr, st, jsPos - st))
End Function

' Get a nested value by dotted path ("data.0.signature"). Returns Empty if missing.
Private Function JGet(ByVal node As Variant, ByVal path As String) As Variant
    Dim parts() As String, i As Long, p As String, cur As Object
    If Not IsObject(node) Then JGet = Empty: Exit Function
    If node Is Nothing Then JGet = Empty: Exit Function
    Set cur = node
    parts = Split(path, ".")
    For i = 0 To UBound(parts)
        p = parts(i)
        If TypeName(cur) = "Dictionary" Then
            If Not cur.Exists(p) Then JGet = Empty: Exit Function
            If IsObject(cur(p)) Then
                Set cur = cur(p)
            Else
                If i = UBound(parts) Then JGet = cur(p) Else JGet = Empty
                Exit Function
            End If
        ElseIf TypeName(cur) = "Collection" Then
            If Not IsNumeric(p) Then JGet = Empty: Exit Function
            If CLng(p) + 1 > cur.Count Or CLng(p) < 0 Then JGet = Empty: Exit Function
            If IsObject(cur(CLng(p) + 1)) Then
                Set cur = cur(CLng(p) + 1)
            Else
                If i = UBound(parts) Then JGet = cur(CLng(p) + 1) Else JGet = Empty
                Exit Function
            End If
        Else
            JGet = Empty: Exit Function
        End If
    Next i
    Set JGet = cur
End Function

' String value at path ("" if missing / null / object)
Private Function JS(ByVal node As Variant, ByVal path As String) As String
    Dim v As Variant
    If IsObject(node) Then
        If IsObject(JGet(node, path)) Then Exit Function
        v = JGet(node, path)
        If IsNull(v) Or IsEmpty(v) Then Exit Function
        If VarType(v) = vbBoolean Then JS = LCase$(CStr(v)) Else JS = CStr(v)
    End If
End Function

' Object (Dictionary / Collection) at path, or Nothing
Private Function JObj(ByVal node As Variant, ByVal path As String) As Object
    If Not IsObject(node) Then Exit Function
    If IsObject(JGet(node, path)) Then Set JObj = JGet(node, path)
End Function

Private Function JoinColl(c As Object, ByVal maxN As Long) As String
    Dim v As Variant, n As Long
    If c Is Nothing Then Exit Function
    If TypeName(c) <> "Collection" Then Exit Function
    For Each v In c
        If Not IsObject(v) Then
            n = n + 1
            If n > maxN Then JoinColl = JoinColl & ", ...": Exit Function
            JoinColl = JoinColl & IIf(Len(JoinColl) > 0, ", ", "") & CStr(v)
        End If
    Next v
End Function

'==================================================================================================
'  SIGMA -> IBM QRADAR AQL
'  Pure VBA (no Dictionary / RegExp / MSXML) so it behaves the same everywhere. Mirrors aql.py of the
'  web app. Field names come from the 'AQL Field Map' sheet (falls back to the built-in defaults).
'  Sheet 'Sigma to AQL': paste / load a Sigma rule and convert. Sigma rules from Recorded Future are
'  converted automatically into the 'QRadar AQL' column of 'Detection Rules'.
'==================================================================================================
' YAML node model: map  = Collection("{}", Array(key, value), ...)
'                  list = Collection("[]", value, ...)
'                  scalar = String / Double / Boolean / Null
Private yL() As String, yI() As Long, yN As Long, yMulti As Boolean
Private aW As String, aUsed As Collection, aUnm As Collection
Private fK() As String, fV() As String, fN As Long
Private lK() As String, lV() As String, lN As Long
Private eK() As String, eV() As String, eN As Long
Private aLikeEsc As Boolean, aHints As Boolean, aWindow As String, aMaxCols As Long
Private gTok() As String, gTN As Long, gTP As Long, gDet As Collection
Private gPLsPlat As String, gPRest As String, gPDet As String, gPCols As String, gPAgg As Boolean, gPOk As Boolean
Private aMapT As Double

' ---------------------------------------------------------------- public entry point
' Returns the AQL (multi-line, readable). notes = warnings separated by " | ". "" + notes on failure.
Public Function SigmaToAql(ByVal sigma As String, ByRef notes As String, Optional ByVal tWin As String = "") As String
    Dim rule As Collection, det As Collection, condV As Variant, conds As Collection, i As Long, c As String
    Dim whereDet As String, parts As Collection, agg As Variant, hasAgg As Boolean, a As String
    Dim lsF As Collection, ls As Variant, win As String, tf As Variant, where_ As String
    Dim cols As String, tail As String, q As String, x As Variant, nExtra As Long
    Dim grp As String, measure As String, g As Variant, op As String

    On Error GoTo fail
    notes = ""
    gPOk = False: gPLsPlat = "": gPRest = "": gPDet = "": gPCols = "": gPAgg = False
    AqlLoadMap
    aW = "": Set aUsed = New Collection: Set aUnm = New Collection
    Set rule = YamlParse(sigma)
    If yMulti Then AWarn "Rule collection (multiple YAML documents) - only the first document was converted"
    If Not YGetObj(rule, "detection", det) Then Err.Raise vbObjectError + 513, , "Sigma rule has no 'detection' / 'condition'"
    If Not YIsMap(det) Then Err.Raise vbObjectError + 513, , "Sigma rule has no 'detection' / 'condition'"
    Set gDet = det
    Set conds = New Collection
    YGetAny det, "condition", condV
    If IsObject(condV) Then
        For i = 2 To condV.Count: conds.Add CStr(condV(i)): Next i
    ElseIf IsEmpty(condV) Then
        Err.Raise vbObjectError + 513, , "Sigma rule has no 'detection' / 'condition'"
    Else
        conds.Add CStr(condV)
    End If

    Set parts = New Collection
    For i = 1 To conds.Count
        c = conds(i)
        If InStr(c, "|") > 0 Then
            a = Mid$(c, InStr(c, "|") + 1): c = Left$(c, InStr(c, "|") - 1)
            agg = AqlParseAgg(a)
            If IsArray(agg) Then
                hasAgg = True
            Else
                AWarn "Aggregation '" & Trim$(a) & "' not supported - only the filter part was converted"
            End If
        End If
        parts.Add AqlParseCondition(c)
    Next i
    If parts.Count = 1 Then
        whereDet = parts(1)
    Else
        whereDet = "(" & JoinCol(parts, " OR ") & ")"
    End If

    Set lsF = New Collection
    YGetAny rule, "logsource", ls
    If IsObject(ls) Then AqlLogsource ls, lsF
    YGetAny det, "timeframe", tf
    win = Trim$(tWin)
    If Len(win) = 0 Then win = AqlTimeframe(tf)
    If Not IsEmpty(tf) And Not IsNull(tf) And Not hasAgg Then AWarn "Sigma timeframe " & CStr(tf) & " used as the search window (" & win & ")"

    where_ = ""
    For Each x In lsF
        where_ = where_ & IIf(Len(where_) > 0, vbLf & "  AND ", "") & x
    Next x
    where_ = where_ & IIf(Len(where_) > 0, vbLf & "  AND ", "") & whereDet

    If hasAgg Then
        grp = ""
        If Len(agg(1)) > 0 Then
            For Each g In Split(agg(1), ",")
                If Len(Trim$(g)) > 0 Then grp = grp & IIf(Len(grp) > 0, ", ", "") & AqlCol(Trim$(g))
            Next g
        End If
        If Len(agg(0)) > 0 Then measure = "UNIQUECOUNT(" & AqlCol(CStr(agg(0))) & ")" Else measure = "COUNT(*)"
        op = agg(2): If op = "==" Then op = "="
        cols = IIf(Len(grp) > 0, Replace(grp, ", ", "," & vbLf & "  ") & "," & vbLf & "  ", "") & measure & " AS ""Match Count""," & vbLf & _
               "  MIN(devicetime) AS ""First Seen""," & vbLf & "  MAX(devicetime) AS ""Last Seen"""
        tail = IIf(Len(grp) > 0, vbLf & "GROUP BY " & grp, "") & vbLf & "HAVING " & measure & " " & op & " " & agg(3)
        If Len(grp) = 0 Then AWarn "count() without 'by' returns a single total row"
    Else
        cols = "DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS ""Event Time""," & vbLf & _
               "  LOGSOURCENAME(logsourceid) AS ""Log Source""," & vbLf & "  QIDNAME(qid) AS ""Event Name""," & vbLf & _
               "  sourceip," & vbLf & "  destinationip," & vbLf & "  username"
        For Each x In aUsed
            If x <> "sourceip" And x <> "destinationip" And x <> "username" And InStr(x, "(") = 0 Then
                If nExtra < aMaxCols Then cols = cols & "," & vbLf & "  " & x: nExtra = nExtra + 1
            End If
        Next x
        tail = vbLf & "ORDER BY devicetime DESC"
    End If
    q = "SELECT" & vbLf & "  " & cols & vbLf & "FROM events" & vbLf & "WHERE " & where_ & tail & vbLf & win
    For Each x In aUnm
        AWarn "Sigma field '" & x & "' is not in the AQL Field Map - used as custom property """ & x & """; map it to your QRadar property name"
    Next x
    ' parts for the Detection Pack: platform filters | category filters | detection | columns
    For Each x In lsF
        If Left$(x, 17) = "LOGSOURCETYPENAME" Then
            gPLsPlat = gPLsPlat & IIf(Len(gPLsPlat) > 0, Chr$(1), "") & x
        Else
            gPRest = gPRest & IIf(Len(gPRest) > 0, Chr$(1), "") & x
        End If
    Next x
    For Each x In aUsed
        If x <> "sourceip" And x <> "destinationip" And x <> "username" And InStr(x, "(") = 0 Then gPCols = gPCols & IIf(Len(gPCols) > 0, Chr$(1), "") & x
    Next x
    gPDet = whereDet: gPAgg = hasAgg: gPOk = True
    notes = aW
    SigmaToAql = q
    Exit Function
fail:
    notes = "Could not convert to AQL: " & Err.Description
    SigmaToAql = ""
End Function

' Single-line form of the multi-line AQL (same query).
Public Function AqlOneLine(ByVal aql As String) As String
    Dim s As String
    s = Replace(aql, vbLf & "  ", " ")
    s = Replace(s, vbLf, " ")
    AqlOneLine = s
End Function

Private Sub AWarn(ByVal w As String)
    If InStr(1, " | " & aW & " | ", " | " & w & " | ", vbBinaryCompare) > 0 Then Exit Sub
    aW = aW & IIf(Len(aW) > 0, " | ", "") & w
End Sub

Private Function JoinCol(c As Collection, ByVal sep As String) As String
    Dim x As Variant, s As String, first As Boolean
    first = True
    For Each x In c
        If Not first Then s = s & sep
        s = s & x: first = False
    Next x
    JoinCol = s
End Function

Private Sub AddUniq(c As Collection, ByVal s As String)
    Dim x As Variant
    For Each x In c
        If x = s Then Exit Sub
    Next x
    c.Add s
End Sub

' ---------------------------------------------------------------- field / logsource map
Private Sub AF(ByVal k As String, ByVal v As String)
    Dim i As Long
    For i = 1 To fN
        If fK(i) = k Then fV(i) = v: Exit Sub
    Next i
    fN = fN + 1
    If fN > UBound(fK) Then ReDim Preserve fK(1 To fN + 64): ReDim Preserve fV(1 To fN + 64)
    fK(fN) = k: fV(fN) = v
End Sub

Private Sub AL(ByVal k As String, ByVal v As String)
    Dim i As Long
    For i = 1 To lN
        If lK(i) = k Then lV(i) = v: Exit Sub
    Next i
    lN = lN + 1
    If lN > UBound(lK) Then ReDim Preserve lK(1 To lN + 32): ReDim Preserve lV(1 To lN + 32)
    lK(lN) = k: lV(lN) = v
End Sub

Private Sub AE(ByVal k As String, ByVal v As String)
    Dim i As Long
    For i = 1 To eN
        If eK(i) = k Then eV(i) = v: Exit Sub
    Next i
    eN = eN + 1
    If eN > UBound(eK) Then ReDim Preserve eK(1 To eN + 16): ReDim Preserve eV(1 To eN + 16)
    eK(eN) = k: eV(eN) = v
End Sub

Private Sub AqlLoadMap()
    Dim ws As Object, lo As Object, v As Variant, r As Long, s As String
    If aMapT > 0 And Abs(Timer - aMapT) < 10 And fN > 0 Then Exit Sub     ' reuse for 10 s
    aMapT = Timer
    fN = 0: lN = 0: eN = 0
    ReDim fK(1 To 256): ReDim fV(1 To 256): ReDim lK(1 To 64): ReDim lV(1 To 64): ReDim eK(1 To 32): ReDim eV(1 To 32)
    AqlDefaults
    aLikeEsc = True: aHints = True: aWindow = "LAST 24 HOURS": aMaxCols = 8
    On Error Resume Next
    s = UCase$(Trim$(Cfg("AQL_LIKE_ESCAPE"))): If s = "FALSE" Then aLikeEsc = False
    s = UCase$(Trim$(Cfg("AQL_EVENTID_HINTS"))): If s = "FALSE" Then aHints = False
    s = UCase$(Trim$(Cfg("AQL_TIME_WINDOW"))): If Left$(s, 5) = "LAST " Then aWindow = s
    Set ws = Nothing
    Set ws = ThisWorkbook.Worksheets(SH_AQLMAP)
    If Not ws Is Nothing Then
        Set lo = Nothing: Set lo = ws.ListObjects("tblAqlFields")
        If Not lo Is Nothing Then
            If Not lo.DataBodyRange Is Nothing Then
                v = lo.DataBodyRange.Value
                For r = 1 To UBound(v, 1)
                    If Len(Trim$(CStr(v(r, 1)))) > 0 And Len(Trim$(CStr(v(r, 2)))) > 0 Then AF Trim$(CStr(v(r, 1))), Trim$(CStr(v(r, 2)))
                Next r
            End If
        End If
        Set lo = Nothing: Set lo = ws.ListObjects("tblAqlLogsources")
        If Not lo Is Nothing Then
            If Not lo.DataBodyRange Is Nothing Then
                v = lo.DataBodyRange.Value
                For r = 1 To UBound(v, 1)
                    If Len(Trim$(CStr(v(r, 1)))) > 0 Then AL LCase$(Trim$(CStr(v(r, 1)))), Trim$(CStr(v(r, 2)))
                Next r
            End If
        End If
        Set lo = Nothing: Set lo = ws.ListObjects("tblAqlEventIds")
        If Not lo Is Nothing Then
            If Not lo.DataBodyRange Is Nothing Then
                v = lo.DataBodyRange.Value
                For r = 1 To UBound(v, 1)
                    If Len(Trim$(CStr(v(r, 1)))) > 0 Then AE LCase$(Trim$(CStr(v(r, 1)))), Trim$(CStr(v(r, 2)))
                Next r
            End If
        End If
    End If
    On Error GoTo 0
End Sub

Private Function MapField(ByVal k As String) As String
    Dim i As Long
    For i = 1 To fN
        If fK(i) = k Then MapField = fV(i): Exit Function
    Next i
    For i = 1 To fN
        If LCase$(fK(i)) = LCase$(k) Then MapField = fV(i): Exit Function
    Next i
End Function

Private Function IsNativeCol(ByVal f As String) As Boolean
    IsNativeCol = InStr(1, "|sourceip|destinationip|sourceport|destinationport|username|protocolid|sourcemac|destinationmac|" & _
        "eventcount|eventdirection|magnitude|severity|credibility|relevance|qid|category|highlevelcategory|logsourceid|" & _
        "devicetype|starttime|endtime|devicetime|identityip|identityusername|identityhostname|sourcev6|destinationv6|" & _
        "payload|hasidentity|postnatsourceip|postnatdestinationip|prenatsourceip|prenatdestinationip|domainid|", _
        "|" & LCase$(f) & "|", vbBinaryCompare) > 0
End Function

Private Function IsNumericCol(ByVal f As String) As Boolean
    IsNumericCol = InStr(1, "|sourceport|destinationport|protocolid|eventcount|magnitude|severity|credibility|relevance|" & _
        "qid|category|highlevelcategory|logsourceid|devicetype|", "|" & LCase$(f) & "|", vbBinaryCompare) > 0
End Function

Private Function AqlCol(ByVal sf As String) As String
    Dim f As String, e As String
    f = MapField(sf)
    If Len(f) = 0 Then f = sf: AddUniq aUnm, sf
    If InStr(f, "(") > 0 Or IsNativeCol(f) Then e = f Else e = """" & Replace(f, """", "") & """"
    AddUniq aUsed, e
    AqlCol = e
End Function

' ---------------------------------------------------------------- value helpers
Private Function AqlQ(ByVal s As String) As String
    AqlQ = "'" & Replace(s, "'", "''") & "'"
End Function

Private Function AqlLit(ByVal c As String) As String
    If aLikeEsc And (c = "\" Or c = "%" Or c = "_") Then AqlLit = "\" & c Else AqlLit = c
End Function

Private Function AqlLike(ByVal s As String) As String
    Dim i As Long, c As String, n As String, o As String
    i = 1
    Do While i <= Len(s)
        c = Mid$(s, i, 1)
        n = ""
        If i < Len(s) Then n = Mid$(s, i + 1, 1)
        If c = "\" And (n = "*" Or n = "?" Or n = "\") Then
            o = o & AqlLit(n): i = i + 2
        Else
            If c = "*" Then
                o = o & "%"
            ElseIf c = "?" Then
                o = o & "_"
            Else
                o = o & AqlLit(c)
            End If
            i = i + 1
        End If
    Loop
    AqlLike = o
End Function

Private Function NumStr(ByVal v As Variant) As String
    NumStr = Trim$(Str$(CDbl(v)))
    If Left$(NumStr, 1) = "." Then NumStr = "0" & NumStr
    If Left$(NumStr, 2) = "-." Then NumStr = "-0" & Mid$(NumStr, 2)
End Function

Private Function IsNum(ByVal v As Variant) As Boolean
    IsNum = (VarType(v) = vbDouble Or VarType(v) = vbLong Or VarType(v) = vbInteger Or VarType(v) = vbSingle Or VarType(v) = vbCurrency)
End Function

Private Function AllDigits(ByVal s As String) As Boolean
    Dim i As Long
    If Len(s) = 0 Then Exit Function
    For i = 1 To Len(s)
        If Mid$(s, i, 1) < "0" Or Mid$(s, i, 1) > "9" Then Exit Function
    Next i
    AllDigits = True
End Function

Private Function EncBytes(ByVal s As String, ByVal enc As String) As Variant
    ' returns a 0-based array of byte values (Long)
    Dim out() As Long, n As Long, i As Long, cp As Long, k As Long, lo_ As Long
    ReDim out(0 To Len(s) * 4 + 2)
    n = 0
    If enc = "utf16" Then out(0) = &HFF: out(1) = &HFE: n = 2
    i = 1
    Do While i <= Len(s)
        cp = AscW(Mid$(s, i, 1)) And &HFFFF&
        If enc = "utf16le" Or enc = "utf16" Then
            out(n) = cp And &HFF&: out(n + 1) = (cp \ 256) And &HFF&: n = n + 2
        ElseIf enc = "utf16be" Then
            out(n) = (cp \ 256) And &HFF&: out(n + 1) = cp And &HFF&: n = n + 2
        Else
            If cp >= &HD800& And cp <= &HDBFF& And i < Len(s) Then         ' surrogate pair
                lo_ = AscW(Mid$(s, i + 1, 1)) And &HFFFF&
                cp = &H10000 + (cp - &HD800&) * &H400& + (lo_ - &HDC00&): i = i + 1
            End If
            If cp < &H80& Then
                out(n) = cp: n = n + 1
            ElseIf cp < &H800& Then
                out(n) = &HC0& Or (cp \ &H40&): out(n + 1) = &H80& Or (cp And &H3F&): n = n + 2
            ElseIf cp < &H10000 Then
                out(n) = &HE0& Or (cp \ &H1000&): out(n + 1) = &H80& Or ((cp \ &H40&) And &H3F&)
                out(n + 2) = &H80& Or (cp And &H3F&): n = n + 3
            Else
                out(n) = &HF0& Or (cp \ &H40000): out(n + 1) = &H80& Or ((cp \ &H1000&) And &H3F&)
                out(n + 2) = &H80& Or ((cp \ &H40&) And &H3F&): out(n + 3) = &H80& Or (cp And &H3F&): n = n + 4
            End If
        End If
        i = i + 1
    Loop
    If n = 0 Then EncBytes = Array(): Exit Function
    ReDim Preserve out(0 To n - 1)
    EncBytes = out
End Function

Private Function B64(b As Variant, ByVal prefixSpaces As Long) As String
    Const A As String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    Dim d() As Long, n As Long, i As Long, k As Long, x As Long, o As String, m As Long
    m = 0
    On Error Resume Next
    m = UBound(b) - LBound(b) + 1
    On Error GoTo 0
    n = m + prefixSpaces
    If n = 0 Then Exit Function
    ReDim d(0 To n - 1)
    For i = 0 To prefixSpaces - 1: d(i) = 32: Next i
    For i = 0 To m - 1: d(prefixSpaces + i) = b(LBound(b) + i): Next i
    For i = 0 To n - 1 Step 3
        x = d(i) * &H10000
        If i + 1 < n Then x = x + d(i + 1) * &H100&
        If i + 2 < n Then x = x + d(i + 2)
        o = o & Mid$(A, (x \ &H40000) + 1, 1) & Mid$(A, ((x \ &H1000&) And 63) + 1, 1)
        If i + 1 < n Then o = o & Mid$(A, ((x \ &H40&) And 63) + 1, 1) Else o = o & "="
        If i + 2 < n Then o = o & Mid$(A, (x And 63) + 1, 1) Else o = o & "="
    Next i
    B64 = o
End Function

Private Sub B64Offsets(b As Variant, out As Collection)
    Dim i As Long, enc As String, st As Long, en As Long, m As Long
    m = 0
    On Error Resume Next
    m = UBound(b) - LBound(b) + 1
    On Error GoTo 0
    For i = 0 To 2
        enc = B64(b, i)
        st = Choose(i + 1, 0, 2, 3)
        en = Len(enc) - Choose(((m + i) Mod 3) + 1, 0, 3, 2)
        If en > st Then AddUniq out, Mid$(enc, st + 1, en - st)
    Next i
End Sub

Private Function LeadReplace(ByVal s As String, ByVal f As String, ByVal t As String, ByRef hit As Boolean) As String
    ' replace f at the start of s or after whitespace
    Dim i As Long, o As String, prev As String, c As String
    hit = False
    For i = 1 To Len(s)
        c = Mid$(s, i, 1)
        If c = f And (i = 1 Or prev = " " Or prev = vbTab) Then o = o & t: hit = True Else o = o & c
        prev = c
    Next i
    LeadReplace = o
End Function

Private Sub WinDash(ByVal s As String, out As Collection)
    Dim r As String, hit As Boolean, d As Variant
    AddUniq out, s
    r = LeadReplace(s, "-", "/", hit): If hit Then AddUniq out, r
    r = LeadReplace(s, "/", "-", hit): If hit Then AddUniq out, r
    For Each d In Array(ChrW(8211), ChrW(8212), ChrW(8213))
        r = LeadReplace(s, "-", CStr(d), hit): If hit Then AddUniq out, r
    Next d
End Sub

' ---------------------------------------------------------------- detection -> AQL
Private Function HasMod(ByVal mods As String, ByVal m As String) As Boolean
    HasMod = InStr(1, mods, "|" & m & "|", vbBinaryCompare) > 0
End Function

Private Function AqlFieldCond(ByVal key As String, vals As Variant) As String
    Dim parts() As String, fname As String, mods As String, i As Long, col As String, x As Variant
    Dim raw As Collection, tv As Collection, ex As Collection, vs As Collection, enc As String, v As Variant
    Dim op As String, s As String, pat As String, sym As String, b As Variant, y As Variant, allNum As Boolean, inl As String
    parts = Split(key, "|")
    fname = parts(0)
    mods = "|"
    For i = 1 To UBound(parts)
        If Len(parts(i)) > 0 Then mods = mods & LCase$(parts(i)) & "|"
    Next i
    For i = 1 To UBound(parts)
        If Len(parts(i)) > 0 And InStr("|contains|startswith|endswith|all|re|i|m|s|cidr|exists|cased|windash|base64|base64offset|wide|utf16le|utf16be|utf16|lt|lte|gt|gte|fieldref|expand|", "|" & LCase$(parts(i)) & "|") = 0 Then
            AWarn "Unsupported modifier '|" & parts(i) & "' on " & fname & " - ignored"
        End If
    Next i
    If HasMod(mods, "expand") Then AWarn "'|expand' placeholders on " & fname & " must be replaced manually"
    If Len(fname) = 0 Then
        col = "UTF8(payload)": AddUniq aUsed, col
    Else
        col = AqlCol(fname)
    End If
    Set raw = New Collection
    If IsObject(vals) Then
        For i = 2 To vals.Count: raw.Add vals(i): Next i
    Else
        raw.Add vals
    End If
    If HasMod(mods, "exists") Then
        s = LCase$(CStr(raw(1)))
        If s = "true" Or s = "yes" Or s = "1" Then AqlFieldCond = col & " IS NOT NULL" Else AqlFieldCond = col & " IS NULL"
        Exit Function
    End If
    enc = ""
    If HasMod(mods, "utf16le") Then
        enc = "utf16le"
    ElseIf HasMod(mods, "utf16be") Then
        enc = "utf16be"
    ElseIf HasMod(mods, "utf16") Then
        enc = "utf16"
    ElseIf HasMod(mods, "wide") Then
        enc = "utf16le"
    End If
    Set tv = New Collection
    For Each v In raw
        If IsNull(v) Or IsNum(v) Or VarType(v) = vbBoolean Then
            tv.Add v
        Else
            Set vs = New Collection
            If HasMod(mods, "windash") Then WinDash CStr(v), vs Else vs.Add CStr(v)
            If HasMod(mods, "base64") Or HasMod(mods, "base64offset") Then
                For Each y In vs
                    b = EncBytes(CStr(y), IIf(Len(enc) > 0, enc, "utf8"))
                    If HasMod(mods, "base64offset") Then
                        B64Offsets b, tv
                    Else
                        tv.Add B64(b, 0)
                    End If
                Next y
            Else
                If Len(enc) > 0 Then AWarn "'|" & IIf(HasMod(mods, "wide"), "wide", enc) & "' on " & fname & " without base64 - matched as plain text"
                For Each y In vs: tv.Add y: Next y
            End If
        End If
    Next v
    If HasMod(mods, "cased") Then op = "LIKE" Else op = "ILIKE"
    Set ex = New Collection
    allNum = True
    For Each v In tv
        If IsNull(v) Then
            ex.Add col & " IS NULL": allNum = False
        ElseIf HasMod(mods, "cidr") Then
            ex.Add "INCIDR(" & AqlQ(CStr(v)) & ", " & col & ")": allNum = False
        ElseIf HasMod(mods, "re") Then
            ex.Add col & IIf(HasMod(mods, "i"), " IMATCHES ", " MATCHES ") & AqlQ(CStr(v)): allNum = False
        ElseIf HasMod(mods, "lt") Or HasMod(mods, "lte") Or HasMod(mods, "gt") Or HasMod(mods, "gte") Then
            If HasMod(mods, "lte") Then
                sym = "<="
            ElseIf HasMod(mods, "lt") Then
                sym = "<"
            ElseIf HasMod(mods, "gte") Then
                sym = ">="
            Else
                sym = ">"
            End If
            If IsNum(v) Then s = NumStr(v) Else s = CStr(v)
            ex.Add col & " " & sym & " " & s: allNum = False
        ElseIf HasMod(mods, "fieldref") Then
            ex.Add col & " = " & AqlCol(CStr(v)): allNum = False
        ElseIf VarType(v) = vbBoolean Then
            ex.Add col & " ILIKE " & AqlQ(LCase$(CStr(v))): allNum = False
        ElseIf IsNum(v) And Not (HasMod(mods, "contains") Or HasMod(mods, "startswith") Or HasMod(mods, "endswith")) Then
            ex.Add col & " = " & NumStr(v)
        Else
            If IsNum(v) Then s = NumStr(v) Else s = CStr(v)
            pat = AqlLike(s)
            If HasMod(mods, "contains") Then
                pat = "%" & pat & "%"
            ElseIf HasMod(mods, "startswith") Then
                pat = pat & "%"
            ElseIf HasMod(mods, "endswith") Then
                pat = "%" & pat
            End If
            If IsNumericCol(col) And AllDigits(s) And pat = s Then
                ex.Add col & " = " & s
            Else
                ex.Add col & " " & op & " " & AqlQ(pat): allNum = False
            End If
        End If
    Next v
    If ex.Count = 0 Then AqlFieldCond = "1=1": Exit Function
    If ex.Count = 1 Then AqlFieldCond = ex(1): Exit Function
    If allNum And Not HasMod(mods, "all") Then
        inl = ""
        For Each y In ex
            inl = inl & IIf(Len(inl) > 0, ", ", "") & Mid$(y, Len(col) + 4)
        Next y
        AqlFieldCond = col & " IN (" & inl & ")"
        Exit Function
    End If
    AqlFieldCond = "(" & JoinCol(ex, IIf(HasMod(mods, "all"), " AND ", " OR ")) & ")"
End Function

Private Function AqlKeywords(vals As Variant, ByVal fromIdx As Long) As String
    Dim ex As New Collection, i As Long, kw As String
    AddUniq aUsed, "UTF8(payload)"
    For i = fromIdx To vals.Count
        If Not IsNull(vals(i)) Then
            If IsNum(vals(i)) Then kw = NumStr(vals(i)) Else kw = CStr(vals(i))
            ex.Add "UTF8(payload) ILIKE " & AqlQ("%" & AqlLike(kw) & "%")
        End If
    Next i
    If ex.Count = 1 Then AqlKeywords = ex(1) Else AqlKeywords = "(" & JoinCol(ex, " OR ") & ")"
End Function

Private Function AqlSelection(node As Variant, ByVal nm As String) As String
    Dim ex As New Collection, i As Long, it As Variant, allMaps As Boolean, allScal As Boolean, one As New Collection
    If Not IsObject(node) Then
        If IsNull(node) Or IsEmpty(node) Then Err.Raise vbObjectError + 514, , "Selection '" & nm & "' is empty"
        one.Add node
        AqlSelection = AqlKeywords(one, 1)
        Exit Function
    End If
    If YIsMap(node) Then
        If node.Count = 1 Then AqlSelection = "1=1": Exit Function
        For i = 2 To node.Count
            it = node(i)
            ex.Add AqlFieldCond(CStr(it(0)), it(1))
        Next i
        If ex.Count = 1 Then AqlSelection = ex(1) Else AqlSelection = "(" & JoinCol(ex, " AND ") & ")"
        Exit Function
    End If
    allMaps = True: allScal = True
    For i = 2 To node.Count
        If IsObject(node(i)) Then
            allScal = False
            If Not YIsMap(node(i)) Then allMaps = False
        Else
            allMaps = False
        End If
    Next i
    If allMaps And node.Count > 1 Then
        For i = 2 To node.Count: ex.Add AqlSelection(node(i), nm): Next i
        If ex.Count = 1 Then AqlSelection = ex(1) Else AqlSelection = "(" & JoinCol(ex, " OR ") & ")"
    ElseIf allScal Then
        AqlSelection = AqlKeywords(node, 2)
    Else
        Err.Raise vbObjectError + 514, , "Unsupported structure in '" & nm & "'"
    End If
End Function

' ---------------------------------------------------------------- condition parser
Private Sub Tokenize(ByVal s As String)
    Dim i As Long, c As String, cur As String
    gTN = 0: ReDim gTok(1 To Len(s) + 2)
    For i = 1 To Len(s)
        c = Mid$(s, i, 1)
        If c = "(" Or c = ")" Or c = " " Or c = vbTab Or c = vbLf Or c = vbCr Then
            If Len(cur) > 0 Then gTN = gTN + 1: gTok(gTN) = cur: cur = ""
            If c = "(" Or c = ")" Then gTN = gTN + 1: gTok(gTN) = c
        Else
            cur = cur & c
        End If
    Next i
    If Len(cur) > 0 Then gTN = gTN + 1: gTok(gTN) = cur
    gTP = 1
End Sub

Private Function TPeek() As String
    If gTP <= gTN Then TPeek = LCase$(gTok(gTP)) Else TPeek = ""
End Function

Private Function TTake() As String
    TTake = gTok(gTP): gTP = gTP + 1
End Function

Private Function AqlParseCondition(ByVal cond As String) As String
    Dim e As String, rest As String, i As Long
    Tokenize cond
    If gTN = 0 Then Err.Raise vbObjectError + 515, , "Empty condition"
    e = CExpr()
    If gTP <= gTN Then
        For i = gTP To gTN: rest = rest & " " & gTok(i): Next i
        Err.Raise vbObjectError + 515, , "Could not parse condition near '" & Trim$(rest) & "'"
    End If
    AqlParseCondition = e
End Function

Private Function CExpr() As String
    Dim p As New Collection
    p.Add CTerm()
    Do While TPeek() = "or"
        TTake
        p.Add CTerm()
    Loop
    If p.Count = 1 Then CExpr = p(1) Else CExpr = "(" & JoinCol(p, " OR ") & ")"
End Function

Private Function CTerm() As String
    Dim p As New Collection
    p.Add CFactor()
    Do While TPeek() = "and"
        TTake
        p.Add CFactor()
    Loop
    If p.Count = 1 Then CTerm = p(1) Else CTerm = "(" & JoinCol(p, " AND ") & ")"
End Function

Private Function CFactor() As String
    Dim t As String, inner As String, q As String, pat As String, p As New Collection, i As Long, it As Variant, nm As String
    t = TPeek()
    If Len(t) = 0 Then Err.Raise vbObjectError + 515, , "Unexpected end of condition"
    If t = "not" Then
        TTake
        inner = CFactor()
        If Left$(inner, 1) = "(" And Right$(inner, 1) = ")" Then CFactor = "NOT " & inner Else CFactor = "NOT (" & inner & ")"
        Exit Function
    End If
    If t = "(" Then
        TTake
        inner = CExpr()
        If TPeek() <> ")" Then Err.Raise vbObjectError + 515, , "Missing ')' in condition"
        TTake
        CFactor = inner
        Exit Function
    End If
    If (t = "1" Or t = "any" Or t = "all") And gTP + 1 <= gTN Then
        If LCase$(gTok(gTP + 1)) = "of" Then
            q = LCase$(TTake()): TTake
            If gTP > gTN Then Err.Raise vbObjectError + 515, , "Missing selection after '" & q & " of'"
            pat = TTake()
            For i = 2 To gDet.Count
                it = gDet(i)
                nm = CStr(it(0))
                If nm <> "condition" And nm <> "timeframe" Then
                    If LCase$(pat) = "them" Or nm Like pat Then p.Add AqlSelection(it(1), nm)
                End If
            Next i
            If p.Count = 0 Then Err.Raise vbObjectError + 515, , "'" & q & " of " & pat & "' matches no selection"
            If p.Count = 1 Then
                CFactor = p(1)
            Else
                CFactor = "(" & JoinCol(p, IIf(q = "all", " AND ", " OR ")) & ")"
            End If
            Exit Function
        End If
    End If
    nm = TTake()
    If InStr(nm, "*") > 0 Or InStr(nm, "?") > 0 Then
        For i = 2 To gDet.Count
            it = gDet(i)
            If CStr(it(0)) <> "condition" And CStr(it(0)) <> "timeframe" And CStr(it(0)) Like nm Then p.Add AqlSelection(it(1), CStr(it(0)))
        Next i
        If p.Count = 0 Then Err.Raise vbObjectError + 515, , "'" & nm & "' matches no selection"
        If p.Count = 1 Then CFactor = p(1) Else CFactor = "(" & JoinCol(p, " OR ") & ")"
        Exit Function
    End If
    For i = 2 To gDet.Count
        it = gDet(i)
        If CStr(it(0)) = nm Then CFactor = AqlSelection(it(1), nm): Exit Function
    Next i
    Err.Raise vbObjectError + 515, , "Condition references unknown selection '" & nm & "'"
End Function

' "count(f) by g > 5" -> Array(f, g, op, n) or Empty
Private Function AqlParseAgg(ByVal a As String) As Variant
    Dim t As String, cl As Long, cf As String, rest As String, by_ As String, op As String, n As String, p As Long, ops As Variant, o As Variant
    t = Trim$(a)
    If LCase$(Left$(t, 6)) <> "count(" Then Exit Function
    cl = InStr(t, ")"): If cl = 0 Then Exit Function
    cf = Trim$(Mid$(t, 7, cl - 7))
    rest = Trim$(Mid$(t, cl + 1))
    ops = Array(">=", "<=", "==", ">", "<", "=")
    p = 0
    For Each o In ops
        If InStr(rest, o) > 0 Then
            If p = 0 Or InStr(rest, o) < p Then p = InStr(rest, o): op = o
        End If
    Next o
    If p = 0 Then Exit Function
    n = Trim$(Mid$(rest, p + Len(op)))
    If Not AllDigits(n) Then Exit Function
    by_ = Trim$(Left$(rest, p - 1))
    If Len(by_) > 0 Then
        If LCase$(Left$(by_, 3)) <> "by " Then Exit Function
        by_ = Trim$(Mid$(by_, 4))
    End If
    AqlParseAgg = Array(cf, by_, op, n)
End Function

Private Function AqlTimeframe(tf As Variant) As String
    Dim s As String, u As String, n As Long
    AqlTimeframe = aWindow
    If IsEmpty(tf) Or IsNull(tf) Then Exit Function
    s = Trim$(CStr(tf))
    If Len(s) < 2 Then Exit Function
    u = Right$(s, 1)
    If Not AllDigits(Left$(s, Len(s) - 1)) Then Exit Function
    n = CLng(Left$(s, Len(s) - 1))
    Select Case u
        Case "s": AqlTimeframe = "LAST " & IIf(n < 60, 1, (n + 59) \ 60) & " MINUTES"
        Case "m": AqlTimeframe = "LAST " & n & " MINUTES"
        Case "h": AqlTimeframe = "LAST " & n & " HOURS"
        Case "d": AqlTimeframe = "LAST " & n & " DAYS"
        Case "M": AqlTimeframe = "LAST " & (n * 30) & " DAYS"
    End Select
End Function

Private Sub AqlLogsource(ls As Variant, out As Collection)
    Dim k As Variant, v As Variant, key As String, i As Long, found As Boolean, cat As String, prod As String, col As String, ids As String
    If Not YIsMap(ls) Then Exit Sub
    For Each k In Array("product", "service", "category")
        YGetAny ls, CStr(k), v
        If Not IsEmpty(v) And Not IsNull(v) And Not IsObject(v) Then
            If Len(Trim$(CStr(v))) > 0 Then
                key = k & ":" & LCase$(Trim$(CStr(v)))
                found = False
                For i = 1 To lN
                    If lK(i) = key Then
                        found = True
                        If Len(lV(i)) > 0 Then out.Add lV(i)
                        Exit For
                    End If
                Next i
                If Not found Then AWarn "No QRadar log source mapping for " & k & ": " & LCase$(Trim$(CStr(v))) & " - add it on the 'AQL Field Map' sheet"
            End If
        End If
    Next k
    YGetAny ls, "category", v: cat = "": If Not IsEmpty(v) And Not IsNull(v) And Not IsObject(v) Then cat = LCase$(Trim$(CStr(v)))
    YGetAny ls, "product", v: prod = "": If Not IsEmpty(v) And Not IsNull(v) And Not IsObject(v) Then prod = LCase$(Trim$(CStr(v)))
    If aHints And (prod = "windows" Or prod = "") And Len(cat) > 0 Then
        For i = 1 To eN
            If eK(i) = cat Then
                ids = Replace(eV(i), " ", "")
                col = AqlCol("EventID")
                If InStr(ids, ",") > 0 Then out.Add col & " IN (" & Replace(ids, ",", ", ") & ")" Else out.Add col & " = " & ids
                Exit For
            End If
        Next i
    End If
End Sub

' ---------------------------------------------------------------- mini YAML parser (Sigma subset)
Private Function YIsMap(v As Variant) As Boolean
    If IsObject(v) Then
        If v.Count > 0 Then
            If VarType(v(1)) = vbString Then YIsMap = (v(1) = "{}")
        End If
    End If
End Function

Private Function YIsList(v As Variant) As Boolean
    If IsObject(v) Then
        If v.Count > 0 Then
            If VarType(v(1)) = vbString Then YIsList = (v(1) = "[]")
        End If
    End If
End Function

Private Sub YGetAny(m As Variant, ByVal k As String, ByRef out As Variant)
    Dim i As Long, it As Variant
    out = Empty
    If Not YIsMap(m) Then Exit Sub
    For i = 2 To m.Count
        it = m(i)
        If CStr(it(0)) = k Then
            If IsObject(it(1)) Then Set out = it(1) Else out = it(1)
            Exit Sub
        End If
    Next i
End Sub

Private Function YGetObj(m As Variant, ByVal k As String, ByRef out As Collection) As Boolean
    Dim v As Variant
    YGetAny m, k, v
    If IsObject(v) Then Set out = v: YGetObj = True
End Function

Private Function StripComment(ByVal s As String) As String
    Dim i As Long, c As String, q As String
    For i = 1 To Len(s)
        c = Mid$(s, i, 1)
        If Len(q) > 0 Then
            If c = q Then q = ""
        ElseIf c = "'" Or c = """" Then
            q = c
        ElseIf c = "#" Then
            If i = 1 Then StripComment = "": Exit Function
            If Mid$(s, i - 1, 1) = " " Or Mid$(s, i - 1, 1) = vbTab Then StripComment = RTrim$(Left$(s, i - 1)): Exit Function
        End If
    Next i
    StripComment = RTrim$(s)
End Function

Private Function YamlParse(ByVal txt As String) As Collection
    Dim lines() As String, i As Long, s As String, ind As Long, t As String, started As Boolean
    txt = Replace(Replace(txt, vbCrLf, vbLf), vbCr, vbLf)
    lines = Split(txt, vbLf)
    ReDim yL(0 To UBound(lines) + 1): ReDim yI(0 To UBound(lines) + 1)
    yN = 0: yMulti = False
    For i = 0 To UBound(lines)
        s = Replace(lines(i), vbTab, "  ")
        t = Trim$(s)
        If t = "---" Or t = "..." Then
            If yN > 0 Then yMulti = True: Exit For
        ElseIf Len(t) > 0 And Left$(t, 1) <> "#" Then
            s = StripComment(s)
            If Len(Trim$(s)) > 0 Then
                ind = Len(s) - Len(LTrim$(s))
                yL(yN) = Trim$(s): yI(yN) = ind: yN = yN + 1
            End If
        End If
    Next i
    If yN = 0 Then Err.Raise vbObjectError + 516, , "No Sigma rule found"
    i = 0
    Set YamlParse = YMap(i, yI(0))
    If Not YIsMap(YamlParse) Then Err.Raise vbObjectError + 516, , "No Sigma rule found"
End Function

Private Function IsListLine(ByVal s As String) As Boolean
    IsListLine = (s = "-" Or Left$(s, 2) = "- ")
End Function

Private Function FindColon(ByVal s As String) As Long
    Dim i As Long, c As String, q As String, depth As Long
    For i = 1 To Len(s)
        c = Mid$(s, i, 1)
        If Len(q) > 0 Then
            If c = q Then q = ""
        ElseIf (c = "'" Or c = """") And i = 1 Then
            q = c
        ElseIf c = ":" Then
            If i = Len(s) Then FindColon = i: Exit Function
            If Mid$(s, i + 1, 1) = " " Then FindColon = i: Exit Function
        End If
    Next i
End Function

Private Function YBlock(ByRef pos As Long, ByVal ind As Long) As Collection
    If IsListLine(yL(pos)) Then Set YBlock = YList(pos, ind) Else Set YBlock = YMap(pos, ind)
End Function

Private Function YMap(ByRef pos As Long, ByVal ind As Long) As Collection
    Dim m As New Collection, ln_ As String, c As Long, k As String, rest As String, child As Variant, blk As String
    m.Add "{}"
    Do While pos < yN
        If yI(pos) < ind Then Exit Do
        If yI(pos) > ind Then
            pos = pos + 1
        Else
            ln_ = yL(pos)
            If IsListLine(ln_) Then Exit Do
            c = FindColon(ln_)
            If c = 0 Then Err.Raise vbObjectError + 516, , "YAML: expected 'key: value' near '" & Left$(ln_, 60) & "'"
            k = YScalarStr(Trim$(Left$(ln_, c - 1)))
            rest = Trim$(Mid$(ln_, c + 1))
            pos = pos + 1
            child = Null
            If Len(rest) = 0 Then
                If pos < yN Then
                    If yI(pos) > ind Then
                        Set child = YBlock(pos, yI(pos))
                    ElseIf yI(pos) = ind And IsListLine(yL(pos)) Then
                        Set child = YList(pos, ind)
                    End If
                End If
            ElseIf Left$(rest, 1) = "|" Or Left$(rest, 1) = ">" Then
                blk = ""
                Do While pos < yN
                    If yI(pos) <= ind Then Exit Do
                    blk = blk & IIf(Len(blk) > 0, vbLf, "") & yL(pos)
                    pos = pos + 1
                Loop
                child = blk
            Else
                YValue rest, child
            End If
            m.Add Array(k, child)
        End If
    Loop
    Set YMap = m
End Function

Private Function YList(ByRef pos As Long, ByVal ind As Long) As Collection
    Dim L As New Collection, content As String, newInd As Long, v As Variant
    L.Add "[]"
    Do While pos < yN
        If yI(pos) <> ind Or Not IsListLine(yL(pos)) Then Exit Do
        content = Trim$(Mid$(yL(pos), 2))
        If Len(content) = 0 Then
            pos = pos + 1
            If pos < yN Then
                If yI(pos) > ind Then L.Add YBlock(pos, yI(pos)) Else L.Add Null
            Else
                L.Add Null
            End If
        ElseIf FindColon(content) > 0 And InStr("'""[{", Left$(content, 1)) = 0 Then
            newInd = ind + Len(yL(pos)) - Len(LTrim$(Mid$(yL(pos), 2))) + 0
            yL(pos) = content: yI(pos) = newInd
            L.Add YMap(pos, newInd)
        Else
            YValue content, v
            If IsObject(v) Then L.Add v Else L.Add v
            pos = pos + 1
        End If
    Loop
    Set YList = L
End Function

Private Sub YValue(ByVal s As String, ByRef out As Variant)
    Dim p As Long
    s = Trim$(s)
    If Left$(s, 1) = "[" Or Left$(s, 1) = "{" Then
        p = 1
        YFlow s, p, out
    Else
        out = YScalar(s)
    End If
End Sub

Private Sub YFlow(ByVal s As String, ByRef p As Long, ByRef out As Variant)
    Dim c As String, L As Collection, v As Variant, k As String, st As Long, q As String
    Do While p <= Len(s) And Mid$(s, p, 1) = " ": p = p + 1: Loop
    c = Mid$(s, p, 1)
    If c = "[" Then
        Set L = New Collection: L.Add "[]": p = p + 1
        Do
            Do While p <= Len(s) And Mid$(s, p, 1) = " ": p = p + 1: Loop
            If p > Len(s) Then Exit Do
            If Mid$(s, p, 1) = "]" Then p = p + 1: Exit Do
            YFlow s, p, v
            If IsObject(v) Then L.Add v Else L.Add v
            Do While p <= Len(s) And Mid$(s, p, 1) = " ": p = p + 1: Loop
            If Mid$(s, p, 1) = "," Then p = p + 1
        Loop
        Set out = L
    ElseIf c = "{" Then
        Set L = New Collection: L.Add "{}": p = p + 1
        Do
            Do While p <= Len(s) And Mid$(s, p, 1) = " ": p = p + 1: Loop
            If p > Len(s) Then Exit Do
            If Mid$(s, p, 1) = "}" Then p = p + 1: Exit Do
            st = p
            Do While p <= Len(s) And Mid$(s, p, 1) <> ":": p = p + 1: Loop
            k = YScalarStr(Trim$(Mid$(s, st, p - st))): p = p + 1
            YFlow s, p, v
            L.Add Array(k, v)
            Do While p <= Len(s) And Mid$(s, p, 1) = " ": p = p + 1: Loop
            If Mid$(s, p, 1) = "," Then p = p + 1
        Loop
        Set out = L
    ElseIf c = "'" Or c = """" Then
        q = c: st = p: p = p + 1
        Do While p <= Len(s)
            If Mid$(s, p, 1) = "\" And q = """" Then
                p = p + 2
            ElseIf Mid$(s, p, 1) = q Then
                If q = "'" And Mid$(s, p + 1, 1) = "'" Then p = p + 2 Else Exit Do
            Else
                p = p + 1
            End If
        Loop
        out = YScalar(Mid$(s, st, p - st + 1)): p = p + 1
    Else
        st = p
        Do While p <= Len(s) And InStr(",]}", Mid$(s, p, 1)) = 0: p = p + 1: Loop
        out = YScalar(Trim$(Mid$(s, st, p - st)))
    End If
End Sub

Private Function YScalarStr(ByVal s As String) As String
    Dim v As Variant
    v = YScalar(s)
    If IsNull(v) Then YScalarStr = "" Else YScalarStr = CStr(v)
End Function

Private Function YScalar(ByVal s As String) As Variant
    Dim i As Long, c As String, o As String, t As String, nd As Long
    s = Trim$(s)
    If Len(s) >= 2 And Left$(s, 1) = "'" And Right$(s, 1) = "'" Then
        YScalar = Replace(Mid$(s, 2, Len(s) - 2), "''", "'")
        Exit Function
    End If
    If Len(s) >= 2 And Left$(s, 1) = """" And Right$(s, 1) = """" Then
        t = Mid$(s, 2, Len(s) - 2)
        i = 1
        Do While i <= Len(t)
            c = Mid$(t, i, 1)
            If c = "\" And i < Len(t) Then
                Select Case Mid$(t, i + 1, 1)
                    Case "n": o = o & vbLf
                    Case "t": o = o & vbTab
                    Case "r": o = o & vbCr
                    Case "0": o = o & Chr$(0)
                    Case Else: o = o & Mid$(t, i + 1, 1)
                End Select
                i = i + 2
            Else
                o = o & c: i = i + 1
            End If
        Loop
        YScalar = o
        Exit Function
    End If
    t = LCase$(s)
    If t = "" Or t = "null" Or t = "~" Then YScalar = Null: Exit Function
    If t = "true" Then YScalar = True: Exit Function
    If t = "false" Then YScalar = False: Exit Function
    ' numbers: -?digits(.digits)?
    t = s
    If Left$(t, 1) = "-" Then t = Mid$(t, 2)
    nd = InStr(t, ".")
    If nd > 0 Then
        If AllDigits(Left$(t, nd - 1)) And AllDigits(Mid$(t, nd + 1)) Then YScalar = Val(s): Exit Function
    ElseIf AllDigits(t) And (Len(t) = 1 Or Left$(t, 1) <> "0") And Len(t) <= 15 Then
        YScalar = CDbl(Val(s)): Exit Function
    End If
    YScalar = s
End Function

' ---------------------------------------------------------------- workbook integration
Private Function SheetExists(ByVal nm As String) As Boolean
    Dim ws As Object
    On Error Resume Next
    Set ws = ThisWorkbook.Worksheets(nm)
    SheetExists = Not ws Is Nothing
    On Error GoTo 0
End Function

Private Function ClipText() As String
    On Error Resume Next
    ClipText = CreateObject("htmlfile").ParentWindow.ClipboardData.GetData("text")
    If Len(ClipText) = 0 Then
        Dim d As Object
        Set d = CreateObject("new:{1C3B4210-F441-11CE-B9EA-00AA006B1A69}")
        d.GetFromClipboard
        ClipText = d.GetText
    End If
End Function

Private Sub ClipSet(ByVal t As String)
    Dim d As Object
    On Error Resume Next
    Set d = CreateObject("new:{1C3B4210-F441-11CE-B9EA-00AA006B1A69}")
    d.SetText t
    d.PutInClipboard
End Sub

Private Function ReadUtf8(ByVal path As String) As String
    Dim st As Object
    Set st = CreateObject("ADODB.Stream")
    st.Type = 2: st.Charset = "utf-8": st.Open
    st.LoadFromFile path
    ReadUtf8 = st.ReadText
    st.Close
    If Left$(ReadUtf8, 1) = ChrW(&HFEFF) Then ReadUtf8 = Mid$(ReadUtf8, 2)
End Function

' Adds 'QRadar AQL' / 'AQL Notes' to tblRules and the 'Sigma to AQL' sheet to workbooks built before this feature.
Public Sub MigrateAql()
    Dim lo As ListObject, lc As ListColumn
    On Error Resume Next
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    If Not lo Is Nothing Then
        If HdrIdx(lo, "QRadar AQL") = 0 Then
            Set lc = lo.ListColumns.Add: lc.Name = "QRadar AQL": lc.Range.ColumnWidth = 90
            lc.DataBodyRange.WrapText = True: lc.DataBodyRange.Font.Name = "Consolas"
        End If
        If HdrIdx(lo, "AQL Notes") = 0 Then
            Set lc = lo.ListColumns.Add: lc.Name = "AQL Notes": lc.Range.ColumnWidth = 50
        End If
    End If
    If Not SheetExists(SH_SIGMA) Then
        Dim ws As Worksheet
        Set ws = ThisWorkbook.Worksheets.Add(After:=ThisWorkbook.Worksheets(SH_RULES))
        ws.Name = SH_SIGMA
        ws.Range("A1").Value = "Sigma -> IBM QRadar AQL": ws.Range("A1").Font.Size = 18: ws.Range("A1").Font.Bold = True
        ws.Range("A4").Value = "Sigma rule (YAML):": ws.Range("A32").Value = "Time window:"
        ws.Range("A34").Value = "QRadar AQL:": ws.Range("A57").Value = "Notes:"
        ws.Range("B32").Value = "From rule / default"
        ws.Columns("A").ColumnWidth = 22: ws.Columns("B:J").ColumnWidth = 16
        ws.Range("B5:J30").Merge: ws.Range("B35:J55").Merge: ws.Range("B58:J64").Merge
        With ws.Range("B5:J30"): .WrapText = True: .VerticalAlignment = -4160: .Font.Name = "Consolas": .Interior.Color = RGB(255, 249, 196): End With
        With ws.Range("B35:J55"): .WrapText = True: .VerticalAlignment = -4160: .Font.Name = "Consolas": End With
        With ws.Range("B58:J64"): .WrapText = True: .VerticalAlignment = -4160: End With
    End If
    On Error GoTo 0
End Sub

' Converts every Sigma rule in tblRules (e.g. after editing the AQL Field Map).
Public Sub RegenerateAql()
    aMapT = 0                                     ' pick up edits on the AQL Field Map sheet
    Dim lo As ListObject, cT As Long, cC As Long, cA As Long, cN As Long, r As Long, v As Variant, notes As String, q As String, n As Long
    MigrateAql
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    If lo.DataBodyRange Is Nothing Then MsgBox "No detection rules yet.", vbInformation: Exit Sub
    cT = HdrIdx(lo, "Rule Type"): cC = HdrIdx(lo, "Rule Content"): cA = HdrIdx(lo, "QRadar AQL"): cN = HdrIdx(lo, "AQL Notes")
    v = lo.DataBodyRange.Value
    Application.ScreenUpdating = False
    For r = 1 To UBound(v, 1)
        If UCase$(CStr(v(r, cT))) = "SIGMA" Then
            q = SigmaToAql(CStr(v(r, cC)), notes)
            lo.DataBodyRange.Cells(r, cA).Value = SafeVal(q)
            If cN > 0 Then lo.DataBodyRange.Cells(r, cN).Value = SafeVal(notes)
            n = n + 1
        End If
    Next r
    Application.ScreenUpdating = True
    MsgBox n & " Sigma rule(s) converted to QRadar AQL.", vbInformation
End Sub

' Copies the AQL of the rule in the active row of 'Detection Rules'.
Public Sub CopySelectedAql()
    Dim lo As ListObject, cA As Long, r As Long, t As String
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    cA = HdrIdx(lo, "QRadar AQL")
    If cA = 0 Or lo.DataBodyRange Is Nothing Then MsgBox "No QRadar AQL column / rules yet.", vbInformation: Exit Sub
    If ActiveSheet.Name <> SH_RULES Then MsgBox "Select a row on the '" & SH_RULES & "' sheet first.", vbInformation: Exit Sub
    r = ActiveCell.Row - lo.DataBodyRange.Row + 1
    If r < 1 Or r > lo.DataBodyRange.Rows.Count Then MsgBox "Select a cell in a rule row first.", vbInformation: Exit Sub
    t = CStr(lo.DataBodyRange.Cells(r, cA).Value)
    If Len(t) = 0 Then MsgBox "This row has no QRadar AQL (only Sigma rules are converted).", vbInformation: Exit Sub
    ClipSet t
    MsgBox "QRadar AQL copied - paste it into QRadar > Log Activity > Advanced Search.", vbInformation
End Sub

Public Sub ConvertSigmaCell()
    Dim ws As Worksheet, sigma As String, notes As String, q As String, win As String
    MigrateAql
    Set ws = ThisWorkbook.Worksheets(SH_SIGMA)
    sigma = CStr(ws.Range("B5").Value)
    If Len(Trim$(sigma)) = 0 Then MsgBox "Paste a Sigma rule into B5, or use 'Convert from Clipboard' / 'Convert Sigma File'.", vbExclamation: Exit Sub
    win = UCase$(Trim$(CStr(ws.Range("B32").Value)))
    If Left$(win, 5) <> "LAST " Then win = ""
    q = SigmaToAql(sigma, notes, win)
    ws.Range("B35").Value = SafeVal(q)
    ws.Range("B58").Value = SafeVal(IIf(Len(notes) > 0, Replace(notes, " | ", vbLf), "none"))
    If Len(q) > 0 Then
        ClipSet q
        MsgBox "QRadar AQL generated and copied to the clipboard." & IIf(Len(notes) > 0, vbLf & vbLf & "Review the notes (B58).", ""), vbInformation, "Sigma -> AQL"
    Else
        MsgBox notes, vbExclamation, "Sigma -> AQL"
    End If
End Sub

Public Sub ConvertSigmaClipboard()
    Dim t As String
    MigrateAql
    t = ClipText()
    If Len(Trim$(t)) = 0 Then MsgBox "The clipboard has no text. Copy the Sigma rule (YAML) first.", vbExclamation: Exit Sub
    ThisWorkbook.Worksheets(SH_SIGMA).Range("B5").Value = SafeVal(t)
    ConvertSigmaCell
End Sub

Public Sub ConvertSigmaFile()
    Dim f As Variant
    MigrateAql
    f = Application.GetOpenFilename("Sigma rules (*.yml;*.yaml),*.yml;*.yaml,All files (*.*),*.*", , "Choose a Sigma rule")
    If VarType(f) = vbBoolean Then Exit Sub
    ThisWorkbook.Worksheets(SH_SIGMA).Range("B5").Value = SafeVal(ReadUtf8(CStr(f)))
    ConvertSigmaCell
End Sub

Public Sub CopyAqlOutput()
    Dim t As String
    t = CStr(ThisWorkbook.Worksheets(SH_SIGMA).Range("B35").Value)
    If Len(t) = 0 Then MsgBox "Convert a Sigma rule first.", vbInformation: Exit Sub
    ClipSet t
    MsgBox "QRadar AQL copied.", vbInformation
End Sub

Public Sub CopyAqlOneLine()
    Dim t As String
    t = CStr(ThisWorkbook.Worksheets(SH_SIGMA).Range("B35").Value)
    If Len(t) = 0 Then MsgBox "Convert a Sigma rule first.", vbInformation: Exit Sub
    ClipSet AqlOneLine(t)
    MsgBox "QRadar AQL (single line) copied.", vbInformation
End Sub

Public Sub ClearSigma()
    With ThisWorkbook.Worksheets(SH_SIGMA)
        .Range("B5").ClearContents: .Range("B35").ClearContents: .Range("B58").ClearContents
    End With
End Sub

Public Sub GoSigma()
    MigrateAql
    ThisWorkbook.Worksheets(SH_SIGMA).Activate
End Sub

' Built-in defaults - generated from the web app's aql.py (DEFAULT_MAP). The 'AQL Field Map' sheet overrides them.
Private Sub AqlDefaults()
    AF "CommandLine", "Process CommandLine"
    AF "Image", "Process Path"
    AF "OriginalFileName", "Original File Name"
    AF "ParentImage", "Parent Process Path"
    AF "ParentCommandLine", "Parent Process CommandLine"
    AF "CurrentDirectory", "Current Directory"
    AF "IntegrityLevel", "Integrity Level"
    AF "Product", "Product"
    AF "Company", "Company"
    AF "Description", "File Description"
    AF "Hashes", "File Hash"
    AF "Imphash", "IMP Hash"
    AF "md5", "MD5 Hash"
    AF "sha1", "SHA1 Hash"
    AF "sha256", "SHA256 Hash"
    AF "ProcessId", "Process ID"
    AF "ParentProcessId", "Parent Process ID"
    AF "ParentUser", "Parent User"
    AF "User", "username"
    AF "SubjectUserName", "username"
    AF "TargetUserName", "username"
    AF "AccountName", "username"
    AF "LogonId", "Logon ID"
    AF "LogonType", "Logon Type"
    AF "IpAddress", "sourceip"
    AF "WorkstationName", "Workstation Name"
    AF "Computer", "Machine Identifier"
    AF "ComputerName", "Machine Identifier"
    AF "Hostname", "Machine Identifier"
    AF "EventID", "EventID"
    AF "Provider_Name", "Provider Name"
    AF "Channel", "Channel"
    AF "TargetFilename", "Filename"
    AF "SourceFilename", "Source Filename"
    AF "ImageLoaded", "Loaded Image"
    AF "Signed", "Signed"
    AF "Signature", "Signature"
    AF "SignatureStatus", "Signature Status"
    AF "TargetObject", "Registry Key"
    AF "Details", "Registry Value Data"
    AF "NewName", "Registry New Name"
    AF "EventType", "Registry Event Type"
    AF "PipeName", "Pipe Name"
    AF "ServiceName", "Service Name"
    AF "ServiceFileName", "Service File Name"
    AF "ImagePath", "Service File Name"
    AF "StartType", "Start Type"
    AF "TaskName", "Task Name"
    AF "ScriptBlockText", "Script Block Text"
    AF "Payload", "Payload Data"
    AF "ContextInfo", "Context Info"
    AF "HostApplication", "Host Application"
    AF "SourceImage", "Source Process Path"
    AF "TargetImage", "Target Process Path"
    AF "GrantedAccess", "Granted Access"
    AF "CallTrace", "Call Trace"
    AF "StartAddress", "Start Address"
    AF "StartModule", "Start Module"
    AF "Destination", "WMI Destination"
    AF "Query", "WMI Query"
    AF "ShareName", "Share Name"
    AF "RelativeTargetName", "Relative Target Name"
    AF "ObjectName", "Object Name"
    AF "ObjectType", "Object Type"
    AF "AccessMask", "Access Mask"
    AF "PrivilegeList", "Privilege List"
    AF "Status", "Status"
    AF "FailureCode", "Failure Code"
    AF "TicketEncryptionType", "Ticket Encryption Type"
    AF "ServiceSid", "Service SID"
    AF "DestinationIp", "destinationip"
    AF "dst_ip", "destinationip"
    AF "DestinationIP", "destinationip"
    AF "SourceIp", "sourceip"
    AF "src_ip", "sourceip"
    AF "SourceIP", "sourceip"
    AF "c-ip", "sourceip"
    AF "DestinationPort", "destinationport"
    AF "dst_port", "destinationport"
    AF "SourcePort", "sourceport"
    AF "src_port", "sourceport"
    AF "Protocol", "Protocol"
    AF "Initiated", "Initiated"
    AF "DestinationHostname", "Destination Host Name"
    AF "SourceHostname", "Source Host Name"
    AF "QueryName", "DNS Query"
    AF "query", "DNS Query"
    AF "QueryResults", "DNS Response"
    AF "answer", "DNS Response"
    AF "record_type", "DNS Record Type"
    AF "c-uri", "URL"
    AF "cs-uri", "URL"
    AF "c-uri-query", "URL Query"
    AF "c-uri-extension", "URL Extension"
    AF "cs-host", "URL Host"
    AF "r-dns", "URL Host"
    AF "c-useragent", "User Agent"
    AF "cs-method", "HTTP Method"
    AF "sc-status", "HTTP Response Code"
    AF "cs-referrer", "HTTP Referrer"
    AF "cs-cookie", "HTTP Cookie"
    AF "url", "URL"
    AF "uri", "URL"
    AF "exe", "Process Path"
    AF "comm", "Process Name"
    AF "a0", "Argument 0"
    AF "a1", "Argument 1"
    AF "a2", "Argument 2"
    AF "a3", "Argument 3"
    AF "type", "Audit Type"
    AF "key", "Audit Key"
    AF "name", "Filename"
    AF "pam_user", "username"
    AF "eventName", "Event Name"
    AF "eventSource", "Event Source"
    AF "userIdentity.arn", "User ARN"
    AF "Operation", "Operation"
    AF "Workload", "Workload"
    AF "ResultStatus", "Result Status"
    AF "OperationName", "Operation Name"
    AF "CategoryValue", "Category"
    AF "ActivityDisplayName", "Activity Name"
    AF "eventType", "Event Type"
    AF "displayMessage", "Display Message"
    AL "product:windows", "LOGSOURCETYPENAME(devicetype) ILIKE '%Windows%'"
    AL "product:linux", "LOGSOURCETYPENAME(devicetype) ILIKE '%Linux%'"
    AL "product:macos", "LOGSOURCETYPENAME(devicetype) ILIKE '%Mac OS%'"
    AL "product:azure", "LOGSOURCETYPENAME(devicetype) ILIKE '%Azure%'"
    AL "product:aws", "LOGSOURCETYPENAME(devicetype) ILIKE '%Amazon AWS%'"
    AL "product:gcp", "LOGSOURCETYPENAME(devicetype) ILIKE '%Google%'"
    AL "product:m365", "LOGSOURCETYPENAME(devicetype) ILIKE '%Office 365%'"
    AL "product:okta", "LOGSOURCETYPENAME(devicetype) ILIKE '%Okta%'"
    AL "product:zeek", "LOGSOURCETYPENAME(devicetype) ILIKE '%Zeek%'"
    AL "service:sysmon", ""
    AL "service:security", ""
    AL "service:system", ""
    AL "service:powershell", ""
    AL "category:proxy", ""
    AL "category:firewall", ""
    AL "category:webserver", ""
    AL "category:dns", ""
    AL "category:process_creation", ""
    AL "category:network_connection", ""
    AL "category:file_event", ""
    AL "category:registry_event", ""
    AL "category:registry_set", ""
    AL "category:registry_add", ""
    AL "category:registry_delete", ""
    AL "category:image_load", ""
    AL "category:driver_load", ""
    AL "category:dns_query", ""
    AL "category:pipe_created", ""
    AL "category:process_access", ""
    AL "category:create_remote_thread", ""
    AL "category:wmi_event", ""
    AL "category:ps_script", ""
    AL "category:ps_module", ""
    AL "category:file_delete", ""
    AL "category:antivirus", ""
    AE "process_creation", "1, 4688"
    AE "network_connection", "3"
    AE "driver_load", "6"
    AE "image_load", "7"
    AE "create_remote_thread", "8"
    AE "raw_access_thread", "9"
    AE "process_access", "10"
    AE "file_event", "11"
    AE "registry_add", "12"
    AE "registry_delete", "12"
    AE "registry_set", "13"
    AE "registry_rename", "14"
    AE "registry_event", "12, 13, 14"
    AE "create_stream_hash", "15"
    AE "pipe_created", "17, 18"
    AE "wmi_event", "19, 20, 21"
    AE "dns_query", "22"
    AE "file_delete", "23, 26"
    AE "process_tampering", "25"
    AE "ps_script", "4104"
    AE "ps_module", "4103"
    AE "ps_classic_start", "400"
End Sub

'==================================================================================================
'  DETECTION PACK - every YARA / Sigma rule ONCE + the fewest QRadar AQL queries
'  Recorded Future links the same Insikt rule sets to every IOC of a malware family, so 'Detection Rules'
'  holds the same rules many times. The pack (sheet 'Detection Pack') keeps each rule once and lists the
'  IOCs it was linked to; Sigma rules are merged into one QRadar query per log-source platform.
'  Export writes ONE .yar, ONE Sigma .yml, ONE .aql and index.csv (same logic as the web app).
'==================================================================================================
Private gPYar As String, gPYml As String, gPAqlTxt As String, gPCsv As String, gPBuilt As Boolean

Private Function NewDict() As Object
    Set NewDict = CreateObject("Scripting.Dictionary")
    NewDict.CompareMode = 0     ' binary: rule names / bodies are case-sensitive
End Function

Private Function RX(ByVal pat As String, Optional ByVal multiLine As Boolean = False) As Object
    Set RX = CreateObject("VBScript.RegExp")
    RX.Pattern = pat: RX.Global = True: RX.IgnoreCase = False: RX.multiLine = multiLine
End Function

' Copy of s with comments (and optionally "string literals") replaced by spaces - same length, newlines kept.
Private Function YaraBlank(ByVal s As String, ByVal blankStrings As Boolean) As String
    Dim i As Long, n As Long, c As String, o() As String, j As Long, inStr_ As Boolean
    n = Len(s)
    If n = 0 Then Exit Function
    ReDim o(1 To n)
    i = 1
    Do While i <= n
        c = Mid$(s, i, 1)
        If inStr_ Then
            If blankStrings And c <> vbLf Then o(i) = " " Else o(i) = c
            If c = "\" And i < n Then
                i = i + 1
                If blankStrings Then o(i) = " " Else o(i) = Mid$(s, i, 1)
            ElseIf c = """" Then
                inStr_ = False
                o(i) = c
            End If
            i = i + 1
        ElseIf c = """" Then
            inStr_ = True: o(i) = c: i = i + 1
        ElseIf c = "/" And Mid$(s, i + 1, 1) = "/" Then
            Do While i <= n
                If Mid$(s, i, 1) = vbLf Then Exit Do
                o(i) = " ": i = i + 1
            Loop
        ElseIf c = "/" And Mid$(s, i + 1, 1) = "*" Then
            j = InStr(i + 2, s, "*/")
            If j = 0 Then j = n - 1
            Do While i <= j + 1 And i <= n
                If Mid$(s, i, 1) = vbLf Then o(i) = vbLf Else o(i) = " "
                i = i + 1
            Loop
        Else
            o(i) = c: i = i + 1
        End If
    Loop
    YaraBlank = Join(o, "")
End Function

Private Function BraceEnd(ByVal clean As String, ByVal openPos As Long) As Long
    Dim i As Long, d As Long, c As String
    For i = openPos To Len(clean)
        c = Mid$(clean, i, 1)
        If c = "{" Then
            d = d + 1
        ElseIf c = "}" Then
            d = d - 1
            If d = 0 Then BraceEnd = i: Exit Function
        End If
    Next i
    BraceEnd = Len(clean)
End Function

Private Sub PackAddIoc(rec As Object, ByVal ioc As String)
    Dim d As Object
    Set d = rec("iocs")
    If Not d.Exists(ioc) Then d.Add ioc, True
End Sub

Private Function NewRec() As Object
    Set NewRec = NewDict()
    NewRec.Add "iocs", NewDict()
End Function

' Splits one YARA rule set and merges its rules into pY (dedupe, same-set newest wins, rename on clash).
Private Sub PackYara(ByVal content As String, ByVal ioc As String, ByVal setName As String, ByVal upd As String, _
                     ByVal doc As String, pY As Object, pYKey As Object, imports As Object, ByRef nSeen As Long, ByRef nRen As Long)
    Dim noCm As String, clean As String, ms As Object, m As Object, st As Long, ob As Long, en As Long
    Dim nm As String, body As String, key As String, txt As String, rec As Object, ren As Object, n As Long
    Dim mine As Collection, it As Variant, k As Variant, newNm As String
    For Each m In RX("^\s*import\s+""([^""]+)""\s*$", True).Execute(content)
        If Not imports.Exists(m.SubMatches(0)) Then imports.Add m.SubMatches(0), True
    Next m
    noCm = YaraBlank(content, False)
    clean = YaraBlank(content, True)
    Set ren = NewDict()
    Set mine = New Collection
    Set ms = RX("\b((?:(?:private|global)\s+)*)rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(:[^{]*)?\{").Execute(clean)
    en = 0
    For Each m In ms
        st = m.FirstIndex + 1
        If st > en Then
            ob = m.FirstIndex + m.Length
            en = BraceEnd(clean, ob)
            nm = m.SubMatches(1)
            txt = Trim$(Mid$(content, st, en - st + 1))
            body = Mid$(noCm, ob, en - ob + 1)
            body = RX("\bmeta\s*:[\s\S]*?(?=\b(?:strings|condition)\s*:)").Replace(body, "")
            body = Trim$(RX("\s+").Replace(body, " "))
            key = nm & "|" & body
            nSeen = nSeen + 1
            If pYKey.Exists(key) Then
                PackAddIoc pY(pYKey(key)), ioc
            ElseIf pY.Exists(nm) Then
                Set rec = pY(nm)
                If Len(doc) > 0 And rec("doc") = doc Then             ' same rule set, changed rule -> newest wins
                    If upd > rec("updated") Then rec("text") = txt: rec("updated") = upd
                    PackAddIoc rec, ioc
                    pYKey(key) = nm
                Else                                                  ' different rule, same name -> rename
                    n = 2
                    Do While pY.Exists(nm & "__" & n): n = n + 1: Loop
                    newNm = nm & "__" & n
                    ren(nm) = newNm
                    nRen = nRen + 1
                    Set rec = NewRec()
                    rec("name") = newNm: rec("orig") = nm: rec("text") = txt: rec("set") = setName
                    rec("updated") = upd: rec("doc") = doc
                    PackAddIoc rec, ioc
                    pY.Add newNm, rec
                    pYKey(key) = newNm
                    mine.Add newNm
                End If
            Else
                Set rec = NewRec()
                rec("name") = nm: rec("orig") = nm: rec("text") = txt: rec("set") = setName
                rec("updated") = upd: rec("doc") = doc
                PackAddIoc rec, ioc
                pY.Add nm, rec
                pYKey(key) = nm
                mine.Add nm
            End If
        End If
    Next m
    If ren.Count > 0 Then         ' keep references between rules of this set working
        For Each it In mine
            txt = pY(it)("text")
            For Each k In ren.Keys
                txt = RX("\b" & k & "\b").Replace(txt, ren(k))
            Next k
            pY(it)("text") = txt
        Next it
    End If
End Sub

Private Function PackIocList(rec As Object, ByVal limit As Long) As String
    Dim k As Variant, n As Long, s As String
    For Each k In rec("iocs").Keys
        n = n + 1
        If n <= limit Then s = s & IIf(Len(s) > 0, ", ", "") & k
    Next k
    If n > limit Then s = s & " (+" & (n - limit) & " more)"
    PackIocList = s
End Function

Private Function CsvQ(ByVal s As String) As String
    CsvQ = """" & Replace(s, """", """""") & """"
End Function

' Builds the pack into the 'Detection Pack' sheet (and the export texts). quiet = no message box.
Public Sub BuildDetectionPack(Optional ByVal quiet As Boolean = False)
    Dim lo As ListObject, v As Variant, r As Long, cIoc As Long, cType As Long, cSet As Long, cFile As Long
    Dim cMatch As Long, cUpd As Long, cLink As Long, cCont As Long, cRun As Long, lastRun As String
    Dim ws As Worksheet, directOnly As Boolean, lastOnly As Boolean, typ As String, ioc As String, content As String
    Dim pY As Object, pYKey As Object, imports As Object, pS As Object, pSAlias As Object, iocs As Object
    Dim nIn As Long, nSeenY As Long, nRen As Long, nSeenS As Long, nYSets As Long, nFail As Long
    Dim rid As String, logic As String, key As String, notes As String, q As String, rec As Object, m As Object
    Dim grp As Object, gOrder As Collection, k As Variant, it As Variant, queries As Collection, aggQ As Collection
    Dim lbl As String, lblCount As Object, title As String, i As Long, det As String, ln As Variant
    Dim yar As String, yml As String, aqt As String, csv As String, qa As Variant, data() As Variant, n As Long

    MigrateAql
    EnsurePackSheet
    Set ws = ThisWorkbook.Worksheets(SH_PACK)
    directOnly = (InStr(1, CStr(ws.Range("B4").Value), "direct", vbTextCompare) > 0)
    lastOnly = (InStr(1, CStr(ws.Range("B5").Value), "last", vbTextCompare) > 0)
    Set lo = ThisWorkbook.Worksheets(SH_RULES).ListObjects(1)
    If lo.DataBodyRange Is Nothing Then
        If Not quiet Then MsgBox "No detection rules yet - run a Recorded Future enrichment first.", vbInformation
        Exit Sub
    End If
    cIoc = HdrIdx(lo, "IOC"): cType = HdrIdx(lo, "Rule Type"): cSet = HdrIdx(lo, "Rule Set (Insikt Note)")
    cFile = HdrIdx(lo, "File Name"): cMatch = HdrIdx(lo, "Matched On"): cUpd = HdrIdx(lo, "Updated")
    cLink = HdrIdx(lo, "RF Note Link"): cCont = HdrIdx(lo, "Rule Content"): cRun = HdrIdx(lo, "Run ID")
    v = lo.DataBodyRange.Value
    If Not IsArray(v) Then Exit Sub
    If lastOnly Then
        For r = 1 To UBound(v, 1)
            If CStr(v(r, cRun)) > lastRun Then lastRun = CStr(v(r, cRun))
        Next r
    End If
    Application.ScreenUpdating = False
    Application.StatusBar = "Building Detection Pack..."
    Set pY = NewDict(): Set pYKey = NewDict(): Set imports = NewDict(): Set pS = NewDict(): Set pSAlias = NewDict()
    Set iocs = NewDict(): Set lblCount = NewDict()
    For r = 1 To UBound(v, 1)
        typ = UCase$(CStr(v(r, cType))): ioc = CStr(v(r, cIoc)): content = CStr(v(r, cCont))
        If Len(content) = 0 Then GoTo nextRow
        If directOnly And InStr(1, CStr(v(r, cMatch)), "IOC (direct)", vbTextCompare) = 0 Then GoTo nextRow
        If lastOnly And CStr(v(r, cRun)) <> lastRun Then GoTo nextRow
        nIn = nIn + 1
        If Not iocs.Exists(ioc) Then iocs.Add ioc, True
        If typ = "YARA" Then
            nYSets = nYSets + 1
            PackYara content, ioc, CStr(v(r, cSet)), CStr(v(r, cUpd)), CStr(v(r, cLink)), pY, pYKey, imports, nSeenY, nRen
        ElseIf typ = "SIGMA" Then
            nSeenS = nSeenS + 1
            rid = ""
            Set m = Nothing
            For Each m In RX("^id:\s*['""]?([0-9A-Za-z-]{8,})", True).Execute(content)
                rid = LCase$(m.SubMatches(0)): Exit For
            Next m
            If Len(rid) > 0 Then
                If pSAlias.Exists("id:" & rid) Then PackAddIoc pS(pSAlias("id:" & rid)), ioc: GoTo nextRow
            End If
            q = SigmaToAql(content, notes)
            If gPOk Then logic = gPLsPlat & "|" & gPRest & "|" & gPDet & "|" & gPAgg Else logic = Trim$(RX("\s+").Replace(content, " "))
            key = ""
            If Len(rid) > 0 Then
                If pSAlias.Exists("id:" & rid) Then key = pSAlias("id:" & rid)
            End If
            If Len(key) = 0 Then
                If pSAlias.Exists("lg:" & logic) Then key = pSAlias("lg:" & logic)
            End If
            If Len(key) > 0 Then
                PackAddIoc pS(key), ioc
                If Len(rid) > 0 Then pSAlias("id:" & rid) = key
            Else
                key = IIf(Len(rid) > 0, rid, "lg" & pS.Count)
                Set rec = NewRec()
                title = ""
                For Each m In RX("^title:\s*(.+)$", True).Execute(content)
                    title = Trim$(Replace(Replace(Replace(m.SubMatches(0), vbCr, ""), "'", ""), """", "")): Exit For
                Next m
                If Len(title) = 0 Then title = CStr(v(r, cFile))
                If lblCount.Exists(title) Then lblCount(title) = lblCount(title) + 1 Else lblCount(title) = 1
                lbl = title: If lblCount(title) > 1 Then lbl = title & " (" & lblCount(title) & ")"
                rec("title") = lbl: rec("set") = CStr(v(r, cSet)): rec("updated") = CStr(v(r, cUpd))
                rec("text") = content: rec("aql") = q: rec("notes") = notes: rec("ok") = gPOk And Len(q) > 0
                rec("agg") = gPAgg: rec("plat") = gPLsPlat: rec("rest") = gPRest: rec("det") = gPDet: rec("cols") = gPCols
                rec("query") = ""
                PackAddIoc rec, ioc
                pS.Add key, rec
                If Len(rid) > 0 Then pSAlias("id:" & rid) = key
                pSAlias("lg:" & logic) = key
                If Not rec("ok") Then nFail = nFail + 1
            End If
        End If
nextRow:
    Next r

    ' ---- consolidated AQL: one query per log-source platform (chunked), count() rules separate
    Set grp = NewDict(): Set gOrder = New Collection: Set queries = New Collection
    For Each k In pS.Keys
        Set rec = pS(k)
        If rec("ok") Then
            If rec("agg") Then
                queries.Add Array("aggregation (count) - cannot be merged", rec("title"), rec("aql"), True)
                rec("query") = queries.Count
            Else
                If Not grp.Exists(rec("plat")) Then grp.Add rec("plat"), New Collection: gOrder.Add rec("plat")
                grp(rec("plat")).Add k
            End If
        End If
    Next k
    Dim aggList As Collection
    Set aggList = queries
    Set queries = New Collection
    For Each k In gOrder
        PackEmitGroup CStr(k), grp(k), pS, queries
    Next k
    For Each it In aggList
        queries.Add it
        For Each k In pS.Keys
            If pS(k)("title") = it(1) And pS(k)("agg") Then pS(k)("query") = queries.Count
        Next k
    Next it

    ' ---- texts for export
    yar = "/*" & vbCrLf & " SOC CTI Detection Pack - YARA (consolidated)" & vbCrLf & " Generated : " & Format(Now, "yyyy-mm-dd hh:nn") & vbCrLf & _
          " Rules     : " & pY.Count & " unique (from " & nSeenY & " rule copies in " & nYSets & " rule set(s))" & vbCrLf & "*/" & vbCrLf & vbCrLf
    For Each k In imports.Keys: yar = yar & "import """ & k & """" & vbCrLf: Next k
    If imports.Count > 0 Then yar = yar & vbCrLf
    For Each k In pY.Keys
        Set rec = pY(k)
        yar = yar & "// " & rec("set") & "  |  updated " & rec("updated") & "  |  linked IOCs: " & PackIocList(rec, 12) & vbCrLf
        If rec("name") <> rec("orig") Then yar = yar & "// renamed from " & rec("orig") & " (name clash with a different rule)" & vbCrLf
        yar = yar & Replace(Replace(rec("text"), vbCrLf, vbLf), vbLf, vbCrLf) & vbCrLf & vbCrLf
    Next k
    yml = "# SOC CTI Detection Pack - Sigma (consolidated): " & pS.Count & " unique rule(s) from " & nSeenS & " copies" & vbCrLf
    For Each k In pS.Keys
        Set rec = pS(k)
        det = Trim$(Replace(Replace(rec("text"), vbCrLf, vbLf), vbLf, vbCrLf))
        If Left$(det, 3) = "---" Then det = Trim$(Mid$(det, 4))
        yml = yml & "---" & vbCrLf & "# " & rec("set") & "  |  linked IOCs: " & PackIocList(rec, 12) & _
              IIf(Len(CStr(rec("query"))) > 0, "  |  QRadar query #" & rec("query"), "") & vbCrLf & det & vbCrLf
    Next k
    aqt = "-- SOC CTI Detection Pack - IBM QRadar AQL (" & queries.Count & " consolidated queries covering " & pS.Count & " Sigma rule(s))" & vbCrLf & _
          "-- Paste ONE query at a time into Log Activity > Advanced Search. Lines starting with -- are notes." & vbCrLf & vbCrLf
    i = 0
    For Each qa In queries
        i = i + 1
        aqt = aqt & "-- ===== Query " & i & " : " & qa(0) & vbCrLf & "-- Covers: " & qa(1) & vbCrLf & vbCrLf & _
              Replace(qa(2), vbLf, vbCrLf) & vbCrLf & vbCrLf
    Next qa
    csv = "Type,Rule,Rule Set (Insikt),Updated,QRadar Query #,Linked IOCs (count),Linked IOCs,Notes" & vbCrLf
    For Each k In pY.Keys
        Set rec = pY(k)
        csv = csv & "YARA," & CsvQ(rec("name")) & "," & CsvQ(rec("set")) & "," & CsvQ(rec("updated")) & ",," & rec("iocs").Count & "," & _
              CsvQ(Join(rec("iocs").Keys, " | ")) & "," & CsvQ(IIf(rec("name") <> rec("orig"), "renamed from " & rec("orig"), "")) & vbCrLf
    Next k
    For Each k In pS.Keys
        Set rec = pS(k)
        csv = csv & "Sigma," & CsvQ(rec("title")) & "," & CsvQ(rec("set")) & "," & CsvQ(rec("updated")) & "," & rec("query") & "," & _
              rec("iocs").Count & "," & CsvQ(Join(rec("iocs").Keys, " | ")) & "," & CsvQ(rec("notes")) & vbCrLf
    Next k
    gPYar = yar: gPYml = yml: gPAqlTxt = aqt: gPCsv = csv: gPBuilt = True

    ' ---- sheet
    With ws
        .Range("B8").Value = nIn: .Range("B9").Value = iocs.Count: .Range("B10").Value = pY.Count
        .Range("B11").Value = pS.Count: .Range("B12").Value = queries.Count
        .Range("B13").Value = SafeVal(IIf(nRen > 0, nRen & " YARA rule(s) renamed NAME__n (name clash). ", "") & _
                            IIf(nFail > 0, nFail & " Sigma rule(s) could not be converted to AQL. ", "") & _
                            "Built " & Format(Now, "yyyy-mm-dd hh:nn") & IIf(directOnly, " - direct rules only", "") & IIf(lastOnly, " - last run only", ""))
    End With
    Set lo = ws.ListObjects("tblPackAql")
    ClearTable lo
    If queries.Count > 0 Then
        ReDim data(1 To queries.Count, 1 To lo.ListColumns.Count)
        i = 0
        For Each qa In queries
            i = i + 1
            data(i, 1) = i: data(i, 2) = SafeVal(qa(0)): data(i, 3) = UBound(Split(qa(1), "; ")) + 1
            data(i, 4) = SafeVal(qa(1)): data(i, 5) = SafeVal(qa(2))
        Next qa
        AppendTable lo, data
    End If
    Set lo = ws.ListObjects("tblPack")
    ClearTable lo
    n = pY.Count + pS.Count
    If n > 0 Then
        ReDim data(1 To n, 1 To lo.ListColumns.Count)
        i = 0
        For Each k In pY.Keys
            Set rec = pY(k): i = i + 1
            data(i, 1) = "YARA": data(i, 2) = SafeVal(rec("name")): data(i, 3) = SafeVal(rec("set")): data(i, 4) = SafeVal(rec("updated"))
            data(i, 5) = "": data(i, 6) = rec("iocs").Count: data(i, 7) = SafeVal(PackIocList(rec, 200))
            data(i, 8) = SafeVal(IIf(rec("name") <> rec("orig"), "renamed from " & rec("orig"), "")): data(i, 9) = SafeVal(rec("text"))
        Next k
        For Each k In pS.Keys
            Set rec = pS(k): i = i + 1
            data(i, 1) = "Sigma": data(i, 2) = SafeVal(rec("title")): data(i, 3) = SafeVal(rec("set")): data(i, 4) = SafeVal(rec("updated"))
            data(i, 5) = rec("query"): data(i, 6) = rec("iocs").Count: data(i, 7) = SafeVal(PackIocList(rec, 200))
            data(i, 8) = SafeVal(rec("notes")): data(i, 9) = SafeVal(rec("text"))
        Next k
        AppendTable lo, data
    End If
    Application.StatusBar = False
    Application.ScreenUpdating = True
    If Not quiet Then
        ws.Activate
        MsgBox "Detection Pack built:" & vbLf & vbLf & nIn & " rule copies for " & iocs.Count & " IOC(s)" & vbLf & _
               "-> " & pY.Count & " unique YARA rule(s)" & vbLf & "-> " & pS.Count & " unique Sigma rule(s)" & vbLf & _
               "-> " & queries.Count & " consolidated QRadar AQL quer" & IIf(queries.Count = 1, "y", "ies") & vbLf & vbLf & _
               "Click 'Export Detection Pack' for the .yar / .yml / .aql files.", vbInformation, "Detection Pack"
    End If
End Sub

' OR-merges the Sigma rules of one log-source platform into as few queries as possible (50 rules / 60k chars).
Private Sub PackEmitGroup(ByVal plat As String, keys As Collection, pS As Object, queries As Collection)
    Const MAXR As Long = 50, MAXC As Long = 60000, MAXCOLS As Long = 12
    Dim chunk As Collection, size As Long, k As Variant, rec As Object, det As String
    Set chunk = New Collection
    For Each k In keys
        Set rec = pS(k)
        det = rec("det")
        If Len(rec("rest")) > 0 Then det = "(" & Replace(rec("rest"), Chr$(1), " AND ") & " AND " & det & ")"
        If chunk.Count > 0 And (chunk.Count >= MAXR Or size + Len(det) > MAXC) Then
            PackEmitChunk plat, chunk, pS, queries
            Set chunk = New Collection: size = 0
        End If
        chunk.Add Array(k, det)
        size = size + Len(det)
    Next k
    If chunk.Count > 0 Then PackEmitChunk plat, chunk, pS, queries
End Sub

Private Function ColHas(c As Collection, ByVal s As String) As Boolean
    Dim x As Variant
    For Each x In c
        If x = s Then ColHas = True: Exit Function
    Next x
End Function

Private Sub PackEmitChunk(ByVal plat As String, chunk As Collection, pS As Object, queries As Collection)
    Dim seen As Object, dets As Collection, cols As Collection, it As Variant, c As Variant, rules As String
    Dim colsTxt As String, detTxt As String, whereTxt As String, q As String, x As Variant, nExtra As Long
    Set seen = NewDict(): Set dets = New Collection: Set cols = New Collection
    For Each it In chunk
        rules = rules & IIf(Len(rules) > 0, "; ", "") & pS(it(0))("title")
        If Not seen.Exists(it(1)) Then seen.Add it(1), True: dets.Add it(1)
        If Len(pS(it(0))("cols")) > 0 Then
            For Each c In Split(pS(it(0))("cols"), Chr$(1))
                If nExtra < 12 And Not ColHas(cols, CStr(c)) Then cols.Add c: nExtra = nExtra + 1
            Next c
        End If
    Next it
    colsTxt = "DATEFORMAT(devicetime, 'yyyy-MM-dd HH:mm:ss') AS ""Event Time""," & vbLf & "  LOGSOURCENAME(logsourceid) AS ""Log Source""," & vbLf & _
              "  QIDNAME(qid) AS ""Event Name""," & vbLf & "  sourceip," & vbLf & "  destinationip," & vbLf & "  username"
    For Each c In cols: colsTxt = colsTxt & "," & vbLf & "  " & c: Next c
    If dets.Count = 1 Then
        detTxt = dets(1)
    Else
        For Each it In dets: detTxt = detTxt & IIf(Len(detTxt) > 0, vbLf & "    OR ", "") & it: Next it
        detTxt = "(" & vbLf & "    " & detTxt & vbLf & "  )"
    End If
    whereTxt = IIf(Len(plat) > 0, Replace(plat, Chr$(1), vbLf & "  AND ") & vbLf & "  AND ", "") & detTxt
    q = "SELECT" & vbLf & "  " & colsTxt & vbLf & "FROM events" & vbLf & "WHERE " & whereTxt & vbLf & "ORDER BY devicetime DESC" & vbLf & aWindow
    queries.Add Array(IIf(Len(plat) > 0, Replace(plat, Chr$(1), " AND "), "(no log source filter)"), rules, q, False)
    For Each it In chunk
        pS(it(0))("query") = queries.Count
    Next it
End Sub

' Writes the pack as ONE file per technology to <workbook folder>\rules\
Public Sub ExportDetectionPack()
    Dim folder As String, n As Long
    BuildDetectionPack True
    If Not gPBuilt Then MsgBox "No detection rules yet - run a Recorded Future enrichment first.", vbInformation: Exit Sub
    folder = ThisWorkbook.Path
    If Len(folder) = 0 Or LCase$(Left$(folder, 4)) = "http" Then folder = Environ$("USERPROFILE") & "\Documents"
    folder = folder & "\rules"
    MakeDir folder
    With ThisWorkbook.Worksheets(SH_PACK)
        If .Range("B10").Value > 0 Then WriteUtf8 folder & "\SOC_CTI_Detection_Pack.yar", gPYar: n = n + 1
        If .Range("B11").Value > 0 Then WriteUtf8 folder & "\SOC_CTI_Detection_Pack_sigma.yml", gPYml: n = n + 1
        If .Range("B12").Value > 0 Then WriteUtf8 folder & "\SOC_CTI_Detection_Pack_QRadar.aql", gPAqlTxt: n = n + 1
        WriteUtf8 folder & "\SOC_CTI_Detection_Pack_index.csv", gPCsv: n = n + 1
        MsgBox "Detection Pack exported (" & n & " files) to:" & vbLf & folder & vbLf & vbLf & _
               .Range("B10").Value & " YARA rule(s) in ONE .yar" & vbLf & .Range("B11").Value & " Sigma rule(s) in ONE .yml" & vbLf & _
               .Range("B12").Value & " consolidated QRadar AQL quer" & IIf(.Range("B12").Value = 1, "y", "ies") & " in ONE .aql", vbInformation
    End With
End Sub

Public Sub CopyPackAql()
    Dim lo As ListObject, r As Long, t As String
    If Not SheetExists(SH_PACK) Then MsgBox "Build the Detection Pack first.", vbInformation: Exit Sub
    Set lo = ThisWorkbook.Worksheets(SH_PACK).ListObjects("tblPackAql")
    If lo.DataBodyRange Is Nothing Then MsgBox "Build the Detection Pack first.", vbInformation: Exit Sub
    If ActiveSheet.Name <> SH_PACK Then MsgBox "Select a query row in the QRadar AQL table first.", vbInformation: Exit Sub
    r = ActiveCell.Row - lo.DataBodyRange.Row + 1
    If r < 1 Or r > lo.DataBodyRange.Rows.Count Then r = 1
    t = CStr(lo.DataBodyRange.Cells(r, 5).Value)
    If Len(t) = 0 Then MsgBox "No query in that row.", vbInformation: Exit Sub
    ClipSet t
    MsgBox "QRadar query #" & r & " copied - paste it into Log Activity > Advanced Search.", vbInformation
End Sub

Public Sub GoPack()
    EnsurePackSheet
    ThisWorkbook.Worksheets(SH_PACK).Activate
End Sub

' Creates the 'Detection Pack' sheet in workbooks built before this feature.
Private Sub EnsurePackSheet()
    Dim ws As Worksheet, lo As ListObject
    If SheetExists(SH_PACK) Then Exit Sub
    Set ws = ThisWorkbook.Worksheets.Add(After:=ThisWorkbook.Worksheets(SH_RULES))
    ws.Name = SH_PACK
    ws.Range("A1").Value = "Detection Pack - every YARA / Sigma rule once + consolidated QRadar AQL"
    ws.Range("A1").Font.Size = 16: ws.Range("A1").Font.Bold = True
    ws.Range("A4").Value = "Rules:": ws.Range("B4").Value = "All linked rules (IOC + related malware)"
    ws.Range("A5").Value = "Runs:": ws.Range("B5").Value = "All runs"
    ws.Range("A8:A13").Value = Application.WorksheetFunction.Transpose(Array("Rule copies in", "IOCs", "Unique YARA", "Unique Sigma", "QRadar queries", "Notes"))
    ws.Range("A15").Value = "Query #": ws.Range("B15").Value = "Log source group": ws.Range("C15").Value = "Rules"
    ws.Range("D15").Value = "Rules covered": ws.Range("E15").Value = "QRadar AQL"
    Set lo = ws.ListObjects.Add(1, ws.Range("A15:E16"), , 1): lo.Name = "tblPackAql"
    ws.Range("G15:O15").Value = Array("Type", "Rule", "Rule Set (Insikt)", "Updated", "QRadar Query #", "Linked IOCs", "Linked IOC list", "Notes", "Rule Source")
    Set lo = ws.ListObjects.Add(1, ws.Range("G15:O16"), , 1): lo.Name = "tblPack"
    ws.Columns("A").ColumnWidth = 16: ws.Columns("B").ColumnWidth = 40: ws.Columns("E").ColumnWidth = 90
    ws.Columns("H").ColumnWidth = 34: ws.Columns("O").ColumnWidth = 80
End Sub

Public Sub BuildDetectionPackUI()
    BuildDetectionPack False
End Sub

Public Sub GoPackBuild()
    GoPack
    BuildDetectionPack False
End Sub
