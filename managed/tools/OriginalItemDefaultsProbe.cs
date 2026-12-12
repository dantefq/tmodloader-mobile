using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using Terraria;
using Terraria.ModLoader;
using TerrariaMobile.Managed;
using TerrariaMobile.Serialization;

// Narrow host probe. Only the pinned item's constructor and SetDefaults run.
// This is deliberately separate from full mod loading or content registration.
static class OriginalItemDefaultsProbe
{
    static int Main(string[] args)
    {
        try
        {
            if (args.Length != 3) throw new ArgumentException("Expected pinned assembly, reviewed item type and source archive");
            if (args[1] is not ("SOTS.Items.HelicopterParts" or "SOTS.Items.Pyramid.Snakeskin" or "SOTS.Items.Fishing.Curgeon"))
                throw new ArgumentException("Item type has no reviewed defaults profile");
            var bytes = File.ReadAllBytes(args[0]);
            if (Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant() !=
                "e96d7591ec56f5236454931ae0a3045be6072d2a7649f70679131bf0f0ee338f")
                throw new InvalidDataException("Pinned assembly hash differs");
            using var stream = new MemoryStream(bytes, false);
            var assembly = AssemblyLoadContext.Default.LoadFromStream(stream);
            var type = assembly.GetType(args[1], true, false);
            if (type.BaseType != typeof(ModItem)) throw new InvalidDataException("Unexpected item base");
            var snapshots = new object[2];
            for (int i = 0; i < snapshots.Length; i++)
            {
                var modItem = (ModItem)Activator.CreateInstance(type);
                var item = new Item { type = 6196 + i };
                modItem.Bind(item);
                modItem.SetDefaults();
                snapshots[i] = new { item.type, item.width, item.height, item.value, item.rare, item.maxStack };
            }
            var extraOverrides = type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic |
                BindingFlags.DeclaredOnly).Where(method => method.IsVirtual && method.Name != "SetDefaults")
                .Select(method => method.Name).OrderBy(name => name, StringComparer.Ordinal).ToArray();
            bool registryRoundtrip = args[1] == "SOTS.Items.HelicopterParts" && extraOverrides.Length == 0 &&
                CheckRegistry(type, args[2], snapshots[0]);
            Console.WriteLine(JsonSerializer.Serialize(new {
                format = "original-item-defaults-host-v1", content_type = type.FullName,
                original_assembly_executed = true, mod_lifecycle_executed = false,
                static_defaults_executed = false, android_verified = false,
                rendering_verified = false, full_mod_compatible = false, registry_roundtrip = registryRoundtrip,
                unaudited_overrides = extraOverrides, snapshots
            }));
            return 0;
        }
        catch (Exception e) { Console.Error.WriteLine(e.GetType().Name + ": " + e.Message); return 2; }
    }

    private static bool CheckRegistry(Type type, string archivePath, object expected)
    {
        using var archive = MobileTmodArchive.OpenFile(archivePath, Convert.FromHexString(
            "4642380a29751664afa9122f01a8cf4491232ef9cd7bdb40e15c6d8e4e7c3790"));
        using var registry = new MobileContentRegistry();
        registry.Add(new PinnedItemMod(), new[] { type }, archive);
        registry.Initialize(6196);
        int id = registry.ItemType("SOTS/HelicopterParts");
        var item = registry.Create(id);
        var image = registry.ReadItemImage(id);
        var binding = new SidecarBinding(Guid.NewGuid(), Guid.NewGuid(), new byte[32]);
        var document = SidecarDocument.Capture(registry, binding,
            new Dictionary<string, Item> { ["inventory/0"] = item });
        var restored = SidecarDocument.Decode(document.Encode()).Restore(registry).Items["inventory/0"];
        string snapshot = JsonSerializer.Serialize(new { restored.type, restored.width, restored.height,
            restored.value, restored.rare, restored.maxStack });
        if (snapshot != JsonSerializer.Serialize(expected) || image.Width != restored.width || image.Height != restored.height)
            throw new InvalidDataException("Registry restore or original image differs from the defaults snapshot");
        return true;
    }

    private sealed class PinnedItemMod : Mod
    {
        public override string Name => "SOTS";
    }
}
