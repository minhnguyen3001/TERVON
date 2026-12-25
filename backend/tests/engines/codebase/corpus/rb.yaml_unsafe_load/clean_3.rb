# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def defaults(request)
    YAML.load(request.body.read)
  end
end
