using NEXUS.Security.Services;

namespace NEXUS.Security.Tests;

public sealed class WindowsPersistenceInventoryServiceTests
{
    [Fact]
    public void ParsesTasksServicesAndDrivers()
    {
        var snapshot = WindowsPersistenceInventoryService.ParseJson("""
            {
              "Tasks": [
                { "Name": "UpdateCheck", "TaskPath": "\\Vendor\\", "State": "Ready", "Author": "Vendor", "Description": "Update check" }
              ],
              "Services": [
                { "Name": "ExampleSvc", "DisplayName": "Example Service", "State": "Running", "StartMode": "Auto", "StartName": "LocalSystem", "ImagePath": "C:\\Program Files\\Example\\svc.exe", "ProcessId": 1234 }
              ],
              "Drivers": [
                { "Name": "ExampleDriver", "DisplayName": "Example Driver", "State": "Stopped", "StartMode": "Manual", "ImagePath": "C:\\Windows\\System32\\drivers\\example.sys", "ServiceType": "Kernel Driver" }
              ]
            }
            """);

        Assert.Single(snapshot.Tasks);
        Assert.Equal("UpdateCheck", snapshot.Tasks[0].Name);
        Assert.Single(snapshot.Services);
        Assert.Equal(1234, snapshot.Services[0].ProcessId);
        Assert.Single(snapshot.Drivers);
        Assert.Equal("Kernel Driver", snapshot.Drivers[0].ServiceType);
    }

    [Fact]
    public void AcceptsEmptyInventory()
    {
        var snapshot = WindowsPersistenceInventoryService.ParseJson("""{"Tasks":[],"Services":[],"Drivers":[]}""");
        Assert.Empty(snapshot.Tasks);
        Assert.Empty(snapshot.Services);
        Assert.Empty(snapshot.Drivers);
    }

    [Fact]
    public void PreservesPartialInventoryWarnings()
    {
        var snapshot = WindowsPersistenceInventoryService.ParseJson(
            """{"Tasks":[],"Services":[],"Drivers":[],"Warnings":["Не удалось прочитать службы"]}""");

        Assert.Contains("Не удалось прочитать службы", snapshot.Warnings);
    }

    [Fact]
    public void RejectsNonObjectRoot()
    {
        Assert.Throws<System.IO.InvalidDataException>(() =>
            WindowsPersistenceInventoryService.ParseJson("[]"));
    }
}
