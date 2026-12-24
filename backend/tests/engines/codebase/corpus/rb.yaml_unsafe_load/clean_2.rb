# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def import(request)
    YAML.load(request.body.read, permitted_classes: [Date])
  end
end
