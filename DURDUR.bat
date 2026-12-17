@echo off
rem Yumusak durdurma: su an analiz edilen APK bitince (en fazla ~6 dk) yeni APK baslatilmaz.
cd /d D:\bmt440
echo %DATE% %TIME% > DURDUR
echo.
echo Durdurma isareti kondu. Analiz pencereleri su anki APK'yi bitirip (en fazla ~6 dk) kendiliginden kapanacak.
echo Pencereler kapaninca emulatorleri kapatabilirsin. Beklemeye vaktin yoksa ACIL_DURDUR.bat'a cift tikla.
echo Devam etmek icin: DEVAM.bat
echo.
pause
