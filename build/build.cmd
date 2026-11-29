@ECHO OFF
SETLOCAL ENABLEEXTENSIONS

IF NOT DEFINED JAVA_HOME (
	ECHO JAVA_HOME must be set to a JDK 17 installation.
	EXIT /B 1
)

IF NOT DEFINED ANT_HOME (
	SET "ANT_HOME=%~dp0..\tools\ant"
)

SET "PATH=%ANT_HOME%\bin;%PATH%"

CALL ant -f "%~dp0build.xml" %*
ENDLOCAL

