# Optional LuaJ desktop scripting adapter. The app runs the Lua VM directly.
-dontwarn javax.script.ScriptEngineFactory

# LuaJ instantiates its library functions through LibFunction.bind reflection.
-keep class org.luaj.vm2.lib.** { *; }
