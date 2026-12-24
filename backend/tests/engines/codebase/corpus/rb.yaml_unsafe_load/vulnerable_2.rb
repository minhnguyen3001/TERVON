# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def import(request)
    Psych.load(request.body.read)
  end
end
