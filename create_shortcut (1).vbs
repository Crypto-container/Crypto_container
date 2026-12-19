' Creates a "Crypto Container" shortcut with the custom icon on the Desktop.
Option Explicit
Dim sh, fso, folder, desktop, target, lnk, errNum, errDesc

Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
folder = fso.GetParentFolderName(WScript.ScriptFullName)
desktop = sh.SpecialFolders("Desktop")

If Not fso.FileExists(folder & "\launch.bat") Or Not fso.FileExists(folder & "\icon.ico") Then
    MsgBox "launch.bat or icon.ico not found next to this script.", 16, "Crypto Container"
    WScript.Quit 1
End If

target = desktop & "\Crypto Container.lnk"

' Remove an old shortcut with the same name so its old arguments do not survive.
On Error Resume Next
If fso.FileExists(target) Then fso.DeleteFile target, True
On Error GoTo 0

On Error Resume Next
Set lnk = sh.CreateShortcut(target)
lnk.TargetPath = folder & "\launch.bat"
lnk.Arguments = ""
lnk.WorkingDirectory = folder
lnk.IconLocation = folder & "\icon.ico,0"
lnk.WindowStyle = 1
lnk.Description = "Crypto Container"
lnk.Save
errNum = Err.Number
errDesc = Err.Description
On Error GoTo 0

If errNum = 0 Then
    MsgBox "Done. The 'Crypto Container' shortcut was created on your Desktop:" & vbCrLf & target, 64, "Crypto Container"
Else
    MsgBox "Could not create the shortcut:" & vbCrLf & target & vbCrLf & vbCrLf & _
           "Error " & Hex(errNum) & ": " & errDesc & vbCrLf & vbCrLf & _
           "Create it manually: right-click launch.bat -> Send to -> Desktop (create shortcut), " & _
           "then Properties -> Change Icon -> choose icon.ico.", 16, "Crypto Container"
    WScript.Quit 1
End If
