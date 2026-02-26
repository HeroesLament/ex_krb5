defmodule ExKrb5.MixProject do
  use Mix.Project

  @version "0.1.1"
  @source_url "https://github.com/HeroesLament/ex_krb5"

  def project do
    [
      app: :ex_krb5,
      version: @version,
      elixir: "~> 1.15",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      docs: docs(),
      name: "ExKrb5",
      source_url: @source_url
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
      {:rustler, "~> 0.36.1", runtime: false},
      {:ex_doc, ">= 0.0.0", only: :dev, runtime: false}
    ]
  end

  defp description do
    "Elixir bindings to macOS Kerberos via GSS.framework. Provides kinit, credential listing, TGT validation, and ticket management for Active Directory environments."
  end

  defp package do
    [
      files: ~w(lib native/ex_krb5/.cargo native/ex_krb5/src native/ex_krb5/Cargo.toml native/ex_krb5/build.rs mix.exs README.md LICENSE),
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url}
    ]
  end

  defp docs do
    [
      main: "ExKrb5",
      source_ref: "v#{@version}",
      source_url: @source_url
    ]
  end
end
