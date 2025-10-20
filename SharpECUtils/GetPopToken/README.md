Building as a single binary from Linux:

```
dotnet publish  -c Release -r win-x64 -p:PublishSingleFile=true
cp bin/Release/net9.0/win-x64/publish/GetPopToken.exe ./
```

Usage:

```
.\GetPopToken.exe [App-ID of ConnectSyncProvisioning_* in Azure AD] [Tentant-Name]
```
