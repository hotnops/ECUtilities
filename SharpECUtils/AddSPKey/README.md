Building as a single binary from Linux:

```
dotnet publish  -c Release -r win-x64 -p:PublishSingleFile=true
cp bin/Release/net9.0/win-x64/publish/AddSPKey.exe ./
```

Usage:

```
.\AddSPKey.exe <BearerToken> <Proof> <AppId> <OutputFile>
```
