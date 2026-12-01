#!/usr/bin/env pwsh
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$CliPath = Join-Path $ScriptDir 'scripts/switchlab_cli.py'

if (Get-Command py -ErrorAction SilentlyContinue) {
    & py -3 $CliPath @args
    exit $LASTEXITCODE
}

foreach ($candidate in @('python3', 'python')) {
    $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -notlike '*\WindowsApps\*') {
        & $cmd.Source $CliPath @args
        exit $LASTEXITCODE
    }
}

[Console]::Error.WriteLine('Error: Python 3 is required to run switchlab.ps1.')
exit 1
