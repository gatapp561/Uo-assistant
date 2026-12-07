# UOAssistShim (optional ClassicUO plugin)

A ~150-line .NET Framework 4.7.2 plugin that forwards copies of packets to the
Python engine on 127.0.0.1:47593 and injects packets the engine sends back. It
never edits, blocks or drops the client's own packets.

Build: `dotnet build -c Release` (any OS with the .NET SDK). Then add the built
`UOAssistShim.dll` to ClassicUO's `settings.json` `plugins` list and run
`uoassist serve <profile>`.

Status: written against ClassicUO's plugin bootstrap (Sept 2026 source:
`Assistant.Engine.Install(IntPtr)`, `OnRecv_new`/`OnSend_new`, `Recv_new`/`Send_new`,
`Tick`). It has **not been compiled yet**: the build machine used so far had no
.NET SDK. Compile and test it before relying on it.

This is the secondary attachment mode. The default mode (`uoassist sniff`)
needs nothing inside the client.
