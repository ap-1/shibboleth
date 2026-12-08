{
  description = "Headless Shibboleth login";

  outputs =
    { self, ... }@args:
    let
      inputs = (import ./.tack) {
        overrides = args.tackOverrides or { };
        flakeInputs = args;
      };
      inherit (inputs) nixpkgs treefmt-nix;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      treefmt =
        pkgs:
        treefmt-nix.lib.evalModule pkgs {
          programs.gofmt.enable = true;
          programs.mdformat.enable = true;
          programs.nixfmt.enable = true;
        };
    in
    {
      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.golangci-lint
          ];
        };
      });

      formatter = forAllSystems (pkgs: (treefmt pkgs).config.build.wrapper);

      checks = forAllSystems (pkgs: {
        formatting = (treefmt pkgs).config.build.check self;
      });
    };
}
