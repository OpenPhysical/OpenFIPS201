@ECHO OFF
SETLOCAL
SET "ROOT=%~dp0.."
ECHO Running Google Java Format...
PUSHD "%ROOT%"
FOR /F "delims=" %%F IN ('git ls-files "src/**/*.java" "build/tools/*.java"') DO (
  java -jar "%ROOT%\tools\google-java-format-1.15.0-all-deps.jar" -i "%%F" || EXIT /B 1
)
POPD
ENDLOCAL
