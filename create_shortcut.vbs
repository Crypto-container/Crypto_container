' Creates "Crypto Container" shortcuts with the custom icon:
' one on the Desktop and one in the project folder.
Option Explicit
Dim sh, fso, folder, desktop, targets, t, lnk

Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
folder = fso.GetParentFolderName(WScript.ScriptFullName)
desktop = sh.SpecialFolders("Desktop")

If Not fso.FileExists(folder & "\launch.bat") Or Not fso.FileExists(folder & "\icon.ico") Then
    MsgBox "launch.bat or icon.ico not found next to this script.", 16, "Crypto Container"
    WScript.Quit 1
End If

targets = Array(desktop & "\Crypto Container.lnk", folder & "\Crypto Container.lnk")
For Each t In targets
    Set lnk = sh.CreateShortcut(t)
    lnk.TargetPath = folder & "\launch.bat"
    lnk.WorkingDirectory = folder
    lnk.IconLocation = folder & "\icon.ico,0"
    lnk.WindowStyle = 1
    lnk.Description = "Crypto Container"
    lnk.Save
Next

MsgBox "Done. The 'Crypto Container' shortcut was created on your Desktop.", 64, "Crypto Container"
