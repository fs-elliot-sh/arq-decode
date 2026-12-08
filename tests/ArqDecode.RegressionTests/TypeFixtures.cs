// These methods are only decompiled as data. Tests never call them.
internal sealed class GlobalTypeFixture
{
    public string Value() => "TYPE_GLOBAL_MARKER";
}

namespace TypeFixtures.Alpha
{
    internal sealed class Widget
    {
        public string Value() => "TYPE_ALPHA_MARKER";
    }

    internal sealed class Outer
    {
        public sealed class Widget
        {
            public string Value() => "TYPE_OUTER_WIDGET_MARKER";
        }

        public sealed class Sibling
        {
            public string Value() => "TYPE_SIBLING_MARKER";
        }

        public sealed class Middle
        {
            public sealed class Leaf
            {
                public string Value() => "TYPE_DEEP_MARKER";
            }
        }
    }

    internal sealed class Other
    {
        public sealed class Widget
        {
            public string Value() => "TYPE_OTHER_WIDGET_MARKER";
        }
    }

    internal sealed class Container<T>
    {
        public string Value() => "TYPE_GENERIC_OUTER_MARKER";

        public sealed class Member<U>
        {
            public string Value() => "TYPE_GENERIC_MEMBER_MARKER";
        }

        public sealed class Leaf
        {
            public string Value() => "TYPE_INHERITED_GENERIC_MARKER";
        }
    }

    internal sealed class Пример
    {
        public string Value() => "TYPE_UNICODE_MARKER";
    }
}

namespace TypeFixtures.Beta
{
    internal sealed class Widget
    {
        public string Value() => "TYPE_BETA_MARKER";
    }
}
