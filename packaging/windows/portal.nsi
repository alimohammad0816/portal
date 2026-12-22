; The Windows installer, built by build.ps1 from a folder laid out like the
; installed one:
;   makensis -DVERSION=x.y.z -DSTAGE=folder -DOUT=file portal.nsi
;
; Runs with a window, or without one: /S. Portal updates itself with the
; latter while the app is open. `portald install` does the system's part.
; The uninstaller keeps profiles and settings unless told otherwise (/PURGE).

Unicode true
SetCompressor /SOLID lzma
ManifestDPIAware true
RequestExecutionLevel admin

!include MUI2.nsh
!include x64.nsh
!include WinVer.nsh
!include LogicLib.nsh
!include FileFunc.nsh

!define UNINSTALL "Software\Microsoft\Windows\CurrentVersion\Uninstall\Portal"
!define WEBVIEW "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Name "Portal"
OutFile "${OUT}"
; Not a choice: only administrators may write there, and the service runs
; what's in it as the system.
InstallDir "$PROGRAMFILES64\Portal"
BrandingText "Portal ${VERSION}"
ShowInstDetails nevershow
ShowUninstDetails nevershow

VIProductVersion "${VERSION}.0"
VIFileVersion "${VERSION}.0"
VIAddVersionKey /LANG=1033 ProductName "Portal"
VIAddVersionKey /LANG=1033 InternalName "portal"
VIAddVersionKey /LANG=1033 ProductVersion "${VERSION}"
VIAddVersionKey /LANG=1033 FileVersion "${VERSION}"
VIAddVersionKey /LANG=1033 FileDescription "Portal installer"
VIAddVersionKey /LANG=1033 LegalCopyright "Portal contributors"

!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!define MUI_ABORTWARNING
; By way of the desktop: the app isn't meant to run as administrator.
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_FUNCTION OpenApp
!define MUI_FINISHPAGE_RUN_TEXT "Open Portal"
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  ${IfNot} ${IsNativeAMD64}
    MessageBox MB_ICONSTOP "Portal needs a 64-bit PC with an Intel or AMD processor." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  ${IfNot} ${AtLeastBuild} 19041
    MessageBox MB_ICONSTOP "Portal needs Windows 10 22H2 or later." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Function OpenApp
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\portal-desktop.exe"'
FunctionEnd

; A program that's running can't be replaced, but it can be renamed.
!macro MoveAside FILE
  ${If} ${FileExists} "${FILE}"
    Delete "${FILE}.old"
    ${If} ${FileExists} "${FILE}.old"
      GetTempFileName $R0 "$INSTDIR"
      Delete "$R0"
      Rename "${FILE}" "$R0.old"
      Delete /REBOOTOK "$R0.old"
    ${Else}
      Rename "${FILE}" "${FILE}.old"
      Delete /REBOOTOK "${FILE}.old"
    ${EndIf}
  ${EndIf}
!macroend

Section "Portal"
  ; The service first: it holds its own files, and OpenVPN's.
  InitPluginsDir
  File "/oname=$PLUGINSDIR\portald.exe" "${STAGE}\portald.exe"
  nsExec::ExecToLog '"$PLUGINSDIR\portald.exe" stop'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Portal's service couldn't be stopped. Restart the PC and try again." /SD IDOK
    SetErrorLevel 3
    Abort
  ${EndIf}

  SetOutPath "$INSTDIR"
  !insertmacro MoveAside "$INSTDIR\portal-desktop.exe"
  !insertmacro MoveAside "$INSTDIR\bin\portal.exe"
  RMDir /r "$INSTDIR\openvpn"
  RMDir /r "$INSTDIR\drivers"
  File /r "${STAGE}\*.*"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; The app draws its window with Edge's engine, which only stripped-down
  ; copies of Windows lack.
  ReadRegStr $0 HKLM "${WEBVIEW}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "Installing Microsoft Edge WebView2"
    File "/oname=$PLUGINSDIR\webview2.exe" "${WEBVIEW2}"
    ExecWait '"$PLUGINSDIR\webview2.exe" /silent /install' $0
    ${If} $0 != 0
      MessageBox MB_ICONEXCLAMATION "Microsoft Edge WebView2 couldn't be installed. Portal's window needs it: get it from microsoft.com/edge/webview2." /SD IDOK
    ${EndIf}
  ${EndIf}

  WriteRegStr HKLM "${UNINSTALL}" "DisplayName" "Portal"
  WriteRegStr HKLM "${UNINSTALL}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL}" "DisplayIcon" "$INSTDIR\portal-desktop.exe"
  WriteRegStr HKLM "${UNINSTALL}" "Publisher" "Portal"
  WriteRegStr HKLM "${UNINSTALL}" "URLInfoAbout" "https://github.com/alimohammad0816/portal"
  WriteRegStr HKLM "${UNINSTALL}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINSTALL}" "EstimatedSize" "$0"
  CreateShortcut "$SMPROGRAMS\Portal.lnk" "$INSTDIR\portal-desktop.exe"

  DetailPrint "Setting up the service and the network adapters"
  nsExec::ExecToLog '"$INSTDIR\portald.exe" install'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "Portal's service couldn't be set up. The reason is in $INSTDIR\data\install.log." /SD IDOK
    SetErrorLevel 4
    Abort
  ${EndIf}
SectionEnd

Section "Uninstall"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/PURGE" $R1
  ${IfNot} ${Errors}
    StrCpy $R2 " --purge"
  ${Else}
    StrCpy $R2 ""
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Remove your profiles and settings too?" /SD IDNO IDNO keep
    StrCpy $R2 " --purge"
    keep:
  ${EndIf}

  nsExec::ExecToLog 'taskkill /F /IM portal-desktop.exe'
  Pop $0
  DetailPrint "Removing the service and the network adapters"
  nsExec::ExecToLog '"$INSTDIR\portald.exe" uninstall$R2'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_ICONEXCLAMATION "Not everything could be removed. The reason is in $TEMP\portal-uninstall.log." /SD IDOK
    SetErrorLevel 4
  ${EndIf}

  Delete "$SMPROGRAMS\Portal.lnk"
  DeleteRegKey HKLM "${UNINSTALL}"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Portal"
  ${If} $R2 != ""
    ExecWait '"$INSTDIR\portal-desktop.exe" --forget-passwords'
    SetShellVarContext current
    RMDir /r "$LOCALAPPDATA\io.github.alimohammad0816.Portal"
    RMDir /r "$APPDATA\io.github.alimohammad0816.Portal"
    SetShellVarContext all
  ${EndIf}
  RMDir /r "$INSTDIR\openvpn"
  RMDir /r "$INSTDIR\drivers"
  RMDir /r "$INSTDIR\licenses"
  RMDir /r /REBOOTOK "$INSTDIR\bin"
  Delete /REBOOTOK "$INSTDIR\portald.exe"
  Delete /REBOOTOK "$INSTDIR\portal-desktop.exe"
  Delete /REBOOTOK "$INSTDIR\*.old"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
